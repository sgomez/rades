//! The six canonicalizations of EN 319 132-1 §6.3 (d), over a document or subtree minus subtrees.

use std::collections::{BTreeMap, HashSet};

use super::tree::{Document, Kind, NodeId};
use super::{XML, XmlError, base};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Method {
    Inclusive10,
    Inclusive11,
    Exclusive,
}

/// A canonicalization method, its comment flag and, for exclusive, the `PrefixList`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Canonicalization {
    pub(crate) method: Method,
    pub(crate) comments: bool,
    /// Exclusive only; `#default` stands for the default namespace.
    pub(crate) inclusive_prefixes: Vec<String>,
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
            .map(|&(_, m, c)| Self::new(m, c))
    }

    pub(crate) fn uri(&self) -> &'static str {
        URIS.iter()
            .find(|(_, m, c)| *m == self.method && *c == self.comments)
            .map(|(u, _, _)| *u)
            .expect("every method has a uri")
    }
}

/// A node or the document, with its descendants, minus the subtrees of `excluded`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NodeSet {
    pub(crate) apex: NodeId,
    pub(crate) excluded: Vec<NodeId>,
    /// Whether comments are in the set; `URI=""` and `#id` leave them out.
    pub(crate) comments: bool,
}

impl NodeSet {
    pub(crate) fn document() -> Self {
        Self::subtree(Document::document_node())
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
    pub(crate) fn canonicalize(&self, set: &NodeSet, c14n: &Canonicalization) -> Vec<u8> {
        let mut writer = Writer {
            doc: self,
            c14n,
            excluded: set.excluded.iter().copied().collect(),
            comments: set.comments && c14n.comments,
            out: Vec::new(),
        };
        let mut chain = std::iter::once(set.apex).chain(self.ancestors(set.apex));
        if chain.any(|n| writer.excluded.contains(&n)) {
            return Vec::new();
        }
        if set.apex == Document::document_node() {
            writer.document();
        } else {
            writer.subtree(set.apex);
        }
        writer.out
    }

    /// Canonical form of the element with identifier `id` once `text` is inserted at `position`.
    pub(crate) fn canonicalize_inserted(
        &self,
        position: super::Position,
        text: &str,
        id: &str,
        c14n: &Canonicalization,
    ) -> Result<Vec<u8>, XmlError> {
        let after = Document::parse(&self.insert(&[(position, text)])?)?;
        let node = after.find_id(id)?;
        Ok(after.canonicalize(&NodeSet::subtree(node), c14n))
    }
}

struct Writer<'a> {
    doc: &'a Document,
    c14n: &'a Canonicalization,
    excluded: HashSet<NodeId>,
    comments: bool,
    out: Vec<u8>,
}

impl Writer<'_> {
    fn document(&mut self) {
        let doc = self.doc;
        let root = doc.root();
        for &child in doc.children(Document::document_node()) {
            if self.excluded.contains(&child) || !self.wanted(child) {
                continue;
            }
            if child > root {
                self.out.push(b'\n');
            }
            self.subtree(child);
            if child < root {
                self.out.push(b'\n');
            }
        }
    }

    fn wanted(&self, id: NodeId) -> bool {
        !matches!(self.doc.node(id).kind, Kind::Comment(_)) || self.comments
    }

    fn subtree(&mut self, apex: NodeId) {
        let doc = self.doc;
        // Each entry: node, whether it is being left, namespaces rendered by its output parent.
        let mut stack = vec![(apex, false, BTreeMap::new())];
        while let Some((id, leaving, rendered)) = stack.pop() {
            if self.excluded.contains(&id) || !self.wanted(id) {
                continue;
            }
            match &doc.node(id).kind {
                Kind::Element(e) if leaving => self.write(&format!("</{}>", e.qname())),
                Kind::Element(_) => {
                    let inner = self.start_tag(id, id == apex, &rendered);
                    stack.push((id, true, BTreeMap::new()));
                    for &child in doc.children(id).iter().rev() {
                        stack.push((child, false, inner.clone()));
                    }
                }
                Kind::Text(t) => self.escape(t, false),
                Kind::Comment(c) => self.write(&format!("<!--{c}-->")),
                Kind::Pi { target, data } if data.is_empty() => {
                    self.write(&format!("<?{target}?>"));
                }
                Kind::Pi { target, data } => self.write(&format!("<?{target} {data}?>")),
                Kind::Document => {}
            }
        }
    }

    fn start_tag(
        &mut self,
        id: NodeId,
        apex: bool,
        rendered: &BTreeMap<String, String>,
    ) -> BTreeMap<String, String> {
        let doc = self.doc;
        let e = doc.element(id).expect("an element");
        let scope = doc.namespaces(id);
        let mut candidates: Vec<String> = if self.c14n.method == Method::Exclusive {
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
        candidates.sort();
        candidates.dedup();
        let mut inner = rendered.clone();
        self.write(&format!("<{}", e.qname()));
        for prefix in candidates {
            let uri = scope.get(&prefix).map_or("", String::as_str);
            if rendered.get(&prefix).map_or("", String::as_str) == uri {
                continue;
            }
            if prefix.is_empty() {
                self.write(" xmlns=\"");
            } else {
                self.write(&format!(" xmlns:{prefix}=\""));
            }
            self.escape(uri, true);
            self.write("\"");
            inner.insert(prefix, uri.to_owned());
        }
        let mut attributes: Vec<(String, String, String, String)> = e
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
        if orphan && self.c14n.method != Method::Exclusive {
            self.inherit(id, &mut attributes);
        }
        attributes.sort();
        for (_, _, qname, value) in attributes {
            self.write(&format!(" {qname}=\""));
            self.escape(&value, true);
            self.write("\"");
        }
        self.write(">");
        inner
    }

    /// Adds the `xml:` attributes that omitted ancestors pass to an apex.
    fn inherit(&self, id: NodeId, attributes: &mut Vec<(String, String, String, String)>) {
        let doc = self.doc;
        let own = |local: &str| {
            attributes
                .iter()
                .any(|(ns, l, _, _)| ns == XML && l == local)
        };
        let mut inherited: BTreeMap<String, String> = BTreeMap::new();
        for ancestor in doc.ancestors(id) {
            let Some(e) = doc.element(ancestor) else {
                continue;
            };
            for a in e
                .attributes
                .iter()
                .filter(|a| a.namespace.as_deref() == Some(XML))
            {
                let simple = matches!(a.local.as_str(), "lang" | "space");
                if (self.c14n.method == Method::Inclusive10 || simple) && !own(&a.local) {
                    inherited
                        .entry(a.local.clone())
                        .or_insert_with(|| a.value.clone());
                }
            }
        }
        for (local, value) in inherited {
            attributes.push((XML.to_owned(), local.clone(), format!("xml:{local}"), value));
        }
        if self.c14n.method == Method::Inclusive11 {
            let mut chain: Vec<String> = doc
                .ancestors(id)
                .filter_map(|a| {
                    doc.element(a)?
                        .attribute(Some(XML), "base")
                        .map(str::to_owned)
                })
                .collect();
            if chain.is_empty() {
                return;
            }
            chain.reverse();
            attributes.retain(|(ns, l, _, _)| !(ns == XML && l == "base"));
            if let Some(own) = doc.element(id).and_then(|e| e.attribute(Some(XML), "base")) {
                chain.push(own.to_owned());
            }
            let joined = chain
                .into_iter()
                .rev()
                .reduce(|r, b| base::join(&b, &r))
                .unwrap_or_default();
            if !joined.is_empty() {
                attributes.push((XML.to_owned(), "base".into(), "xml:base".into(), joined));
            }
        }
    }

    fn write(&mut self, s: &str) {
        self.out.extend_from_slice(s.as_bytes());
    }

    fn escape(&mut self, s: &str, attribute: bool) {
        for c in s.chars() {
            match c {
                '&' => self.write("&amp;"),
                '<' => self.write("&lt;"),
                '>' if !attribute => self.write("&gt;"),
                '"' if attribute => self.write("&quot;"),
                '\t' if attribute => self.write("&#x9;"),
                '\n' if attribute => self.write("&#xA;"),
                '\r' => self.write("&#xD;"),
                c => {
                    let mut buf = [0; 4];
                    self.write(c.encode_utf8(&mut buf));
                }
            }
        }
    }
}
