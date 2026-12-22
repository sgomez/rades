//! The six canonicalizations: C14N 1.0, C14N 1.1 and exclusive C14N, with and without comments.

use std::collections::{BTreeMap, HashSet};
use std::rc::Rc;

use super::tree::{Document, Kind, NodeId};
use super::{XML, base};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Method {
    Inclusive10,
    Inclusive11,
    Exclusive,
}

const URIS: [(&str, Method, bool); 6] = [
    (
        "http://www.w3.org/TR/2001/REC-xml-c14n-20010315",
        Method::Inclusive10,
        false,
    ),
    (
        "http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments",
        Method::Inclusive10,
        true,
    ),
    (
        "http://www.w3.org/2006/12/xml-c14n11",
        Method::Inclusive11,
        false,
    ),
    (
        "http://www.w3.org/2006/12/xml-c14n11#WithComments",
        Method::Inclusive11,
        true,
    ),
    (
        "http://www.w3.org/2001/10/xml-exc-c14n#",
        Method::Exclusive,
        false,
    ),
    (
        "http://www.w3.org/2001/10/xml-exc-c14n#WithComments",
        Method::Exclusive,
        true,
    ),
];

/// A canonicalization method, its comment flag and, for exclusive, the `InclusiveNamespaces`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct Canonicalization {
    pub(crate) method: Method,
    pub(crate) comments: bool,
    /// Exclusive only; `#default` stands for the default namespace.
    pub(crate) inclusive_prefixes: Vec<String>,
}

impl Canonicalization {
    pub(crate) fn new(method: Method, comments: bool) -> Self {
        Self {
            method,
            comments,
            inclusive_prefixes: Vec::new(),
        }
    }

    pub(crate) fn from_uri(uri: &str) -> Option<Self> {
        URIS.iter()
            .find(|(u, _, _)| *u == uri)
            .map(|&(_, method, comments)| Self::new(method, comments))
    }

    pub(crate) fn uri(&self) -> &'static str {
        URIS.iter()
            .find(|(_, m, c)| *m == self.method && *c == self.comments)
            .map(|(u, _, _)| *u)
            .expect("each of the six has a uri")
    }
}

impl Default for Canonicalization {
    /// What XMLDSig writes a node set with when nothing names another: C14N 1.0 (section 4.4.3.2).
    fn default() -> Self {
        Self::new(Method::Inclusive10, false)
    }
}

/// The document or an element with its descendants, minus the subtrees of `excluded`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NodeSet {
    pub(crate) apex: NodeId,
    pub(crate) excluded: Vec<NodeId>,
    /// Whether comments are in the set; `URI=""` and `#id` leave them out.
    pub(crate) comments: bool,
}

impl NodeSet {
    pub(crate) fn document() -> Self {
        Self::subtree(Document::NODE)
    }

    pub(crate) fn subtree(apex: NodeId) -> Self {
        Self {
            apex,
            excluded: Vec::new(),
            comments: true,
        }
    }

    pub(crate) fn without(mut self, excluded: impl IntoIterator<Item = NodeId>) -> Self {
        self.excluded.extend(excluded);
        self
    }
}

impl Document {
    /// The canonical form of `set`, in UTF-8.
    pub(crate) fn canonicalize(&self, set: &NodeSet, c14n: &Canonicalization) -> Vec<u8> {
        let mut writer = Writer {
            doc: self,
            c14n,
            excluded: set.excluded.iter().copied().collect(),
            comments: set.comments && c14n.comments,
            out: String::new(),
        };
        if std::iter::once(set.apex)
            .chain(self.ancestors(set.apex))
            .any(|n| writer.excluded.contains(&n))
        {
            return Vec::new();
        }
        if set.apex == Document::NODE {
            writer.document();
        } else {
            writer.subtree(set.apex);
        }
        writer.out.into_bytes()
    }
}

/// Attributes as they sort: namespace (`""` for none), local name, qualified name, value.
type Attributes = Vec<(String, String, String, String)>;

struct Writer<'a> {
    doc: &'a Document,
    c14n: &'a Canonicalization,
    excluded: HashSet<NodeId>,
    comments: bool,
    out: String,
}

impl Writer<'_> {
    /// Nodes around the root element are separated from it by a line feed.
    fn document(&mut self) {
        let root = self.doc.root();
        for &child in self.doc.children(Document::NODE) {
            if !self.wanted(child) {
                continue;
            }
            if child > root {
                self.out.push('\n');
            }
            self.subtree(child);
            if child < root {
                self.out.push('\n');
            }
        }
    }

    fn wanted(&self, id: NodeId) -> bool {
        !self.excluded.contains(&id)
            && (self.comments || !matches!(self.doc.node(id).kind, Kind::Comment(_)))
    }

    fn subtree(&mut self, apex: NodeId) {
        let doc = self.doc;
        // Node, whether its end tag is next, and the namespaces its output parent left in force.
        let mut stack = vec![(apex, false, Rc::new(BTreeMap::new()))];
        while let Some((id, leaving, rendered)) = stack.pop() {
            if !self.wanted(id) {
                continue;
            }
            match &doc.node(id).kind {
                Kind::Element(e) if leaving => {
                    self.out.push_str("</");
                    self.out.push_str(&e.qname());
                    self.out.push('>');
                }
                Kind::Element(_) => {
                    let inner = Rc::new(self.start_tag(id, id == apex, &rendered));
                    stack.push((id, true, Rc::clone(&inner)));
                    for &child in doc.children(id).iter().rev() {
                        stack.push((child, false, Rc::clone(&inner)));
                    }
                }
                Kind::Text(t) => self.escape(t, false),
                Kind::Comment(c) => {
                    self.out.push_str("<!--");
                    self.out.push_str(c);
                    self.out.push_str("-->");
                }
                Kind::Pi { target, data } => {
                    self.out.push_str("<?");
                    self.out.push_str(target);
                    if !data.is_empty() {
                        self.out.push(' ');
                        self.out.push_str(data);
                    }
                    self.out.push_str("?>");
                }
                Kind::Document => {}
            }
        }
    }

    /// Writes a start tag and returns the namespaces in force for its children.
    fn start_tag(
        &mut self,
        id: NodeId,
        apex: bool,
        rendered: &BTreeMap<String, String>,
    ) -> BTreeMap<String, String> {
        let doc = self.doc;
        let e = doc.element(id).expect("an element");
        let scope = doc.namespaces(id);
        let mut prefixes: Vec<String> = if self.c14n.method == Method::Exclusive {
            let mut used = vec![e.prefix.clone()];
            used.extend(
                e.attributes
                    .iter()
                    .filter(|a| !a.prefix.is_empty() && a.prefix != "xml")
                    .map(|a| a.prefix.clone()),
            );
            for p in &self.c14n.inclusive_prefixes {
                let p = if p == "#default" { "" } else { p.as_str() };
                if p.is_empty() || scope.contains_key(p) {
                    used.push(p.to_owned());
                }
            }
            used
        } else {
            std::iter::once(String::new())
                .chain(scope.keys().cloned())
                .collect()
        };
        prefixes.sort();
        prefixes.dedup();
        let mut inner = rendered.clone();
        self.out.push('<');
        self.out.push_str(&e.qname());
        for prefix in prefixes {
            let uri = scope.get(&prefix).map_or("", String::as_str);
            if rendered.get(&prefix).map_or("", String::as_str) == uri {
                continue;
            }
            self.out.push_str(" xmlns");
            if !prefix.is_empty() {
                self.out.push(':');
                self.out.push_str(&prefix);
            }
            self.out.push_str("=\"");
            self.escape(uri, true);
            self.out.push('"');
            inner.insert(prefix, uri.to_owned());
        }
        let mut attributes: Attributes = e
            .attributes
            .iter()
            .map(|a| {
                (
                    a.namespace.clone().unwrap_or_default(),
                    a.local.clone(),
                    a.qname(),
                    a.value.clone(),
                )
            })
            .collect();
        let orphan = apex && doc.parent(id).is_some_and(|p| doc.element(p).is_some());
        if orphan {
            self.inherit(id, &mut attributes);
        }
        attributes.sort();
        for (_, _, qname, value) in attributes {
            self.out.push(' ');
            self.out.push_str(&qname);
            self.out.push_str("=\"");
            self.escape(&value, true);
            self.out.push('"');
        }
        self.out.push('>');
        inner
    }

    /// Adds the `xml:` attributes that an apex takes from its omitted ancestors.
    fn inherit(&self, id: NodeId, attributes: &mut Attributes) {
        let doc = self.doc;
        let inheritable = |local: &str| match self.c14n.method {
            Method::Inclusive10 => true,
            Method::Inclusive11 => matches!(local, "lang" | "space"),
            Method::Exclusive => false,
        };
        let mut inherited: BTreeMap<&str, &str> = BTreeMap::new();
        for e in doc.ancestors(id).filter_map(|a| doc.element(a)) {
            for a in &e.attributes {
                let own = attributes
                    .iter()
                    .any(|(ns, local, _, _)| ns == XML && *local == a.local);
                if a.namespace.as_deref() == Some(XML) && inheritable(&a.local) && !own {
                    inherited.entry(&a.local).or_insert(&a.value);
                }
            }
        }
        for (local, value) in inherited {
            attributes.push((
                XML.to_owned(),
                local.to_owned(),
                format!("xml:{local}"),
                value.to_owned(),
            ));
        }
        if self.c14n.method == Method::Inclusive11 {
            self.fix_base(id, attributes);
        }
    }

    /// C14N 1.1 §2.4: the `xml:base` of the apex and its omitted ancestors, joined innermost first.
    fn fix_base(&self, id: NodeId, attributes: &mut Attributes) {
        let doc = self.doc;
        let mut bases: Vec<&str> = doc
            .ancestors(id)
            .filter_map(|n| doc.element(n)?.attribute(Some(XML), "base"))
            .collect();
        if bases.is_empty() {
            return;
        }
        bases.reverse();
        bases.extend(doc.element(id).and_then(|e| e.attribute(Some(XML), "base")));
        let joined = bases
            .into_iter()
            .rev()
            .map(str::to_owned)
            .reduce(|reference, base| base::join(&base, &reference))
            .unwrap_or_default();
        attributes.retain(|(ns, local, _, _)| !(ns == XML && local == "base"));
        if !joined.is_empty() {
            attributes.push((XML.to_owned(), "base".into(), "xml:base".into(), joined));
        }
    }

    fn escape(&mut self, s: &str, attribute: bool) {
        for c in s.chars() {
            match c {
                '&' => self.out.push_str("&amp;"),
                '<' => self.out.push_str("&lt;"),
                '>' if !attribute => self.out.push_str("&gt;"),
                '"' if attribute => self.out.push_str("&quot;"),
                '\t' if attribute => self.out.push_str("&#x9;"),
                '\n' if attribute => self.out.push_str("&#xA;"),
                '\r' => self.out.push_str("&#xD;"),
                c => self.out.push(c),
            }
        }
    }
}
