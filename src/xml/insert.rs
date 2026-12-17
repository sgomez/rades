//! Insertion into a document's bytes, which never serializes what is already there (ADR-0004).

use super::XML;
use super::encoding::Encoding;
use super::tree::{Document, NodeId};

/// A place in a document's bytes, and the encoding of what goes there.
#[derive(Debug, Clone)]
pub(crate) struct Splice {
    before: Vec<u8>,
    after: Vec<u8>,
    encoding: Encoding,
}

impl Splice {
    /// A new UTF-8 document that starts with `declaration`.
    pub(crate) fn new_document(declaration: &str) -> Self {
        Self {
            before: declaration.as_bytes().to_vec(),
            after: Vec::new(),
            encoding: Encoding::Utf8,
        }
    }

    /// The document with `fragment` in its place.
    pub(crate) fn with(&self, fragment: &str) -> Vec<u8> {
        let mut out = self.before.clone();
        out.extend(self.encoding.encode(fragment));
        out.extend(&self.after);
        out
    }
}

impl Document {
    /// After the last child of the root; an empty-element root gets an end tag.
    pub(crate) fn last_child_of_root(&self) -> Splice {
        let root = self.root();
        let element = self.element(root).expect("the root is an element");
        let byte = |at: usize| self.encoding.offset(&self.text[..at], self.mark);
        let (before, after) = if let Some(end) = &element.end_tag {
            let at = byte(end.start);
            (self.bytes[..at].to_vec(), self.bytes[at..].to_vec())
        } else {
            let tag = &element.start_tag;
            let mut before = self.bytes[..byte(tag.end - 2)].to_vec();
            before.extend(self.encoding.encode(">"));
            let mut after = self.encoding.encode(&format!("</{}>", element.qname()));
            after.extend(&self.bytes[byte(tag.end)..]);
            (before, after)
        };
        Splice {
            before,
            after,
            encoding: self.encoding,
        }
    }

    /// Right after the node `id`.
    pub(crate) fn after(&self, id: NodeId) -> Splice {
        self.split(self.nodes[id.0].span.end)
    }

    /// After the start tag of the element `id`; `None` for an empty-element tag.
    pub(crate) fn first_child_of(&self, id: NodeId) -> Option<Splice> {
        let element = self.element(id)?;
        element.end_tag.as_ref()?;
        Some(self.split(element.start_tag.end))
    }

    /// Before the end tag of the element `id`; `None` for an empty-element tag.
    pub(crate) fn last_child_of(&self, id: NodeId) -> Option<Splice> {
        let end = self.element(id)?.end_tag.as_ref()?;
        Some(self.split(end.start))
    }

    /// The bytes before and after the character `at` of the decoded text.
    fn split(&self, at: usize) -> Splice {
        let at = self.encoding.offset(&self.text[..at], self.mark);
        Splice {
            before: self.bytes[..at].to_vec(),
            after: self.bytes[at..].to_vec(),
            encoding: self.encoding,
        }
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
