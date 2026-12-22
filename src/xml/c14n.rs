//! The six canonicalizations: C14N 1.0, C14N 1.1 and exclusive C14N, with and without comments.

use std::collections::{BTreeMap, HashMap, HashSet};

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
    pub(crate) excluded: HashSet<NodeId>,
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
            excluded: HashSet::new(),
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
            listed: c14n
                .inclusive_prefixes
                .iter()
                .map(|p| if p == "#default" { "" } else { p })
                .collect(),
            excluded: &set.excluded,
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
    /// The prefixes of the `InclusiveNamespaces`, `""` for the default.
    listed: HashSet<&'a str>,
    excluded: &'a HashSet<NodeId>,
    comments: bool,
    out: String,
}

/// The namespaces in scope where the writer is and those its output has in force, `""` for the
/// default. They change in place, since a copy for each element would multiply their number.
#[derive(Default)]
struct Namespaces<'a> {
    scope: HashMap<&'a str, &'a str>,
    rendered: HashMap<&'a str, &'a str>,
}

/// The bindings an element replaced, `""` for none, in the order it did.
#[derive(Default)]
struct Changes<'a> {
    scope: Vec<(&'a str, &'a str)>,
    rendered: Vec<(&'a str, &'a str)>,
}

impl<'a> Namespaces<'a> {
    fn declare(&mut self, prefix: &'a str, uri: &'a str, changes: &mut Changes<'a>) {
        let outer = self.scope.insert(prefix, uri).unwrap_or_default();
        changes.scope.push((prefix, outer));
    }

    /// The namespace of `prefix`, if the output does not have it in force yet.
    fn render(&mut self, prefix: &'a str, changes: &mut Changes<'a>) -> Option<&'a str> {
        let uri = self.scope.get(prefix).copied().unwrap_or_default();
        let outer = self.rendered.get(prefix).copied().unwrap_or_default();
        if uri == outer {
            return None;
        }
        self.rendered.insert(prefix, uri);
        changes.rendered.push((prefix, outer));
        Some(uri)
    }

    fn undo(&mut self, changes: Changes<'a>) {
        self.scope.extend(changes.scope.into_iter().rev());
        self.rendered.extend(changes.rendered.into_iter().rev());
    }
}

impl<'a> Writer<'a> {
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
        let mut namespaces = Namespaces::default();
        // Node and, when its end tag is next, what its start tag changed in the namespaces.
        let mut stack: Vec<(NodeId, Option<Changes>)> = vec![(apex, None)];
        while let Some((id, leaving)) = stack.pop() {
            if !self.wanted(id) {
                continue;
            }
            match (&doc.node(id).kind, leaving) {
                (Kind::Element(e), Some(changes)) => {
                    self.out.push_str("</");
                    self.out.push_str(&e.qname());
                    self.out.push('>');
                    namespaces.undo(changes);
                }
                (Kind::Element(_), None) => {
                    let changes = self.start_tag(id, id == apex, &mut namespaces);
                    stack.push((id, Some(changes)));
                    stack.extend(doc.children(id).iter().rev().map(|&child| (child, None)));
                }
                (Kind::Text(t), _) => self.escape(t, false),
                (Kind::Comment(c), _) => {
                    self.out.push_str("<!--");
                    self.out.push_str(c);
                    self.out.push_str("-->");
                }
                (Kind::Pi { target, data }, _) => {
                    self.out.push_str("<?");
                    self.out.push_str(target);
                    if !data.is_empty() {
                        self.out.push(' ');
                        self.out.push_str(data);
                    }
                    self.out.push_str("?>");
                }
                (Kind::Document, _) => {}
            }
        }
    }

    /// Writes a start tag and returns what it changed in `namespaces`.
    fn start_tag(
        &mut self,
        id: NodeId,
        apex: bool,
        namespaces: &mut Namespaces<'a>,
    ) -> Changes<'a> {
        let doc = self.doc;
        let e = doc.element(id).expect("an element");
        let mut changes = Changes::default();
        // Under the apex only a declaration can leave a prefix that is always written out of date.
        let mut declared = vec![""];
        let outer = doc.ancestors(id).filter(|_| apex).collect::<Vec<_>>();
        let elements = outer.into_iter().rev().filter_map(|a| doc.element(a));
        for (prefix, uri) in elements.chain([e]).flat_map(|e| &e.declarations) {
            if prefix != "xml" {
                declared.push(prefix);
                namespaces.declare(prefix, uri, &mut changes);
            }
        }
        let mut prefixes = declared;
        if self.c14n.method == Method::Exclusive {
            prefixes.retain(|p| self.listed.contains(p));
            prefixes.push(&e.prefix);
            let attributes = e.attributes.iter().map(|a| a.prefix.as_str());
            prefixes.extend(attributes.filter(|p| !p.is_empty() && *p != "xml"));
        }
        prefixes.sort_unstable();
        prefixes.dedup();
        self.out.push('<');
        self.out.push_str(&e.qname());
        for prefix in prefixes {
            let Some(uri) = namespaces.render(prefix, &mut changes) else {
                continue;
            };
            self.out.push_str(" xmlns");
            if !prefix.is_empty() {
                self.out.push(':');
                self.out.push_str(prefix);
            }
            self.out.push_str("=\"");
            self.escape(uri, true);
            self.out.push('"');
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
        changes
    }

    /// Adds the `xml:` attributes that an apex takes from its omitted ancestors.
    fn inherit(&self, id: NodeId, attributes: &mut Attributes) {
        let doc = self.doc;
        let inheritable = |local: &str| match self.c14n.method {
            Method::Inclusive10 => true,
            Method::Inclusive11 => matches!(local, "lang" | "space"),
            Method::Exclusive => false,
        };
        let own: HashSet<&str> = attributes
            .iter()
            .filter(|(namespace, ..)| namespace == XML)
            .map(|(_, local, ..)| local.as_str())
            .collect();
        let mut inherited: BTreeMap<&str, &str> = BTreeMap::new();
        for e in doc.ancestors(id).filter_map(|a| doc.element(a)) {
            for a in &e.attributes {
                let is_own = own.contains(a.local.as_str());
                if a.namespace.as_deref() == Some(XML) && inheritable(&a.local) && !is_own {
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
