//! Insertion into a document's bytes, which never serializes what is already there (ADR-0004).

use std::collections::BTreeMap;

use super::XML;
use super::encoding::Encoding;
use super::tree::{Document, NodeId};

/// A place in a document's bytes, the encoding of what goes there and what wraps it.
#[derive(Debug, Clone)]
pub(crate) struct Splice {
    bytes: Vec<u8>,
    at: usize,
    encoding: Encoding,
    open: String,
    close: String,
    /// The namespaces in scope inside the wrapping, by prefix.
    scope: BTreeMap<String, String>,
}

impl Splice {
    /// A new UTF-8 document that starts with `declaration`.
    pub(crate) fn new_document(declaration: &str) -> Self {
        Self {
            bytes: declaration.as_bytes().to_vec(),
            at: declaration.len(),
            encoding: Encoding::Utf8,
            open: String::new(),
            close: String::new(),
            scope: BTreeMap::new(),
        }
    }

    /// The same place, where every fragment goes between `open` and `close`, in whose scope each
    /// prefix of `bindings` is bound to its namespace.
    pub(crate) fn wrapped(
        mut self,
        open: String,
        close: String,
        bindings: &[(&str, &str)],
    ) -> Self {
        self.open = open;
        self.close = close;
        for (prefix, namespace) in bindings {
            self.scope
                .insert((*prefix).to_owned(), (*namespace).to_owned());
        }
        self
    }

    /// Whether `prefix` is bound to `namespace` where fragments go.
    pub(crate) fn binds(&self, prefix: &str, namespace: &str) -> bool {
        self.scope
            .get(prefix)
            .is_some_and(|bound| bound == namespace)
    }

    fn encoded(&self, fragment: &str) -> Vec<u8> {
        self.encoding
            .encode(&format!("{}{fragment}{}", self.open, self.close))
    }

    /// The document with `fragment` in its place.
    pub(crate) fn with(&self, fragment: &str) -> Vec<u8> {
        Self::with_all(&[(self, fragment)])
    }

    /// The document with each fragment in the place of its splice, all made from the same bytes;
    /// fragments at the same place keep their order.
    pub(crate) fn with_all(parts: &[(&Self, &str)]) -> Vec<u8> {
        let mut order: Vec<&(&Self, &str)> = parts.iter().collect();
        order.sort_by_key(|(splice, _)| splice.at);
        let bytes = &order.first().expect("at least one fragment").0.bytes;
        let mut out = Vec::new();
        let mut from = 0;
        for (splice, fragment) in order {
            assert_eq!(&splice.bytes, bytes, "splices of one document");
            out.extend(&bytes[from..splice.at]);
            out.extend(splice.encoded(fragment));
            from = splice.at;
        }
        out.extend(&bytes[from..]);
        out
    }
}

impl Document {
    /// A place in `bytes` inside `parent`.
    fn splice_at(&self, parent: NodeId, bytes: Vec<u8>, at: usize) -> Splice {
        Splice {
            bytes,
            at,
            encoding: self.encoding,
            open: String::new(),
            close: String::new(),
            scope: self.namespaces(parent),
        }
    }

    fn byte(&self, at: usize) -> usize {
        self.encoding.offset(&self.text[..at], self.mark)
    }

    /// After the last child of the root; an empty-element root gets an end tag.
    pub(crate) fn last_child_of_root(&self) -> Splice {
        let root = self.root();
        if let Some(splice) = self.last_child_of(root) {
            return splice;
        }
        let element = self.element(root).expect("the root is an element");
        let tag = &element.start_tag;
        let mut bytes = self.bytes[..self.byte(tag.end - 2)].to_vec();
        bytes.extend(self.encoding.encode(">"));
        let at = bytes.len();
        bytes.extend(self.encoding.encode(&format!("</{}>", element.qname())));
        bytes.extend(&self.bytes[self.byte(tag.end)..]);
        self.splice_at(root, bytes, at)
    }

    /// Right after the node `id`.
    pub(crate) fn after(&self, id: NodeId) -> Splice {
        let parent = self.parent(id).unwrap_or(Self::NODE);
        let at = self.byte(self.nodes[id.0].span.end);
        self.splice_at(parent, self.bytes.clone(), at)
    }

    /// After the start tag of the element `id`; `None` for an empty-element tag.
    pub(crate) fn first_child_of(&self, id: NodeId) -> Option<Splice> {
        let element = self.element(id)?;
        element.end_tag.as_ref()?;
        let at = self.byte(element.start_tag.end);
        Some(self.splice_at(id, self.bytes.clone(), at))
    }

    /// Before the end tag of the element `id`; `None` for an empty-element tag.
    pub(crate) fn last_child_of(&self, id: NodeId) -> Option<Splice> {
        let end = self.element(id)?.end_tag.as_ref()?;
        Some(self.splice_at(id, self.bytes.clone(), self.byte(end.start)))
    }

    /// The document's bytes with its root between `start_tag` and `end_tag`.
    pub(crate) fn wrap_root(&self, start_tag: &str, end_tag: &str) -> Vec<u8> {
        let span = &self.node(self.root()).span;
        let byte = |at: usize| self.encoding.offset(&self.text[..at], self.mark);
        let (start, end) = (byte(span.start), byte(span.end));
        let mut out = self.bytes[..start].to_vec();
        out.extend(self.encoding.encode(start_tag));
        out.extend(&self.bytes[start..end]);
        out.extend(self.encoding.encode(end_tag));
        out.extend(&self.bytes[end..]);
        out
    }

    /// The first `xml:base`, `xml:lang` or `xml:space` on `id` or an ancestor that an inclusive
    /// canonicalization of a subtree below `id` would carry over, as `xml:lang`.
    pub(crate) fn inheritable_attribute(&self, id: NodeId) -> Option<String> {
        self.inherited_from(std::iter::once(id).chain(self.ancestors(id)))
    }

    /// The same, for what an inclusive canonicalization of the subtree `id` itself inherits.
    pub(crate) fn inherited_attribute(&self, id: NodeId) -> Option<String> {
        self.inherited_from(self.ancestors(id))
    }

    fn inherited_from(&self, nodes: impl Iterator<Item = NodeId>) -> Option<String> {
        nodes
            .filter_map(|n| self.element(n))
            .flat_map(|e| &e.attributes)
            .find(|a| {
                a.namespace.as_deref() == Some(XML)
                    && matches!(a.local.as_str(), "base" | "lang" | "space")
            })
            .map(|a| format!("xml:{}", a.local))
    }
}
