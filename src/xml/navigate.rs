//! Walking a parsed document: elements by name, their attributes, text and source.

use std::collections::HashMap;

use super::tree::{Document, Element, Kind, NodeId};

impl NodeId {
    /// The document node, parent of the root element.
    pub(crate) const DOCUMENT: Self = Self(0);

    /// The position of the node in its document, below [`Document::node_count`].
    pub(crate) fn index(self) -> usize {
        self.0
    }
}

impl Document {
    pub(crate) fn node_count(&self) -> usize {
        self.nodes.len()
    }

    /// Every element, in document order.
    pub(crate) fn elements(&self) -> impl Iterator<Item = NodeId> + '_ {
        (0..self.nodes.len())
            .map(NodeId)
            .filter(|&id| self.element(id).is_some())
    }

    pub(crate) fn element(&self, id: NodeId) -> Option<&Element> {
        match &self.nodes[id.0].kind {
            Kind::Element(element) => Some(element),
            _ => None,
        }
    }

    pub(crate) fn parent(&self, id: NodeId) -> Option<NodeId> {
        self.nodes[id.0].parent
    }

    /// Whether `id` is an element in `namespace` named `local`.
    pub(crate) fn is(&self, id: NodeId, namespace: &str, local: &str) -> bool {
        self.element(id)
            .is_some_and(|e| e.local == local && e.namespace.as_deref() == Some(namespace))
    }

    /// The child elements of `id`, in document order.
    pub(crate) fn child_elements(&self, id: NodeId) -> impl Iterator<Item = NodeId> + '_ {
        self.nodes[id.0]
            .children
            .iter()
            .copied()
            .filter(|&child| self.element(child).is_some())
    }

    /// The first child element of `id` in `namespace` named `local`.
    pub(crate) fn child(&self, id: NodeId, namespace: &str, local: &str) -> Option<NodeId> {
        self.child_elements(id)
            .find(|&child| self.is(child, namespace, local))
    }

    /// The child elements of `id` in `namespace` named `local`.
    pub(crate) fn children_named<'a>(
        &'a self,
        id: NodeId,
        namespace: &'a str,
        local: &'a str,
    ) -> impl Iterator<Item = NodeId> + 'a {
        self.child_elements(id)
            .filter(move |&child| self.is(child, namespace, local))
    }

    /// The value of the attribute of `id` named `local` with no namespace.
    pub(crate) fn attribute(&self, id: NodeId, local: &str) -> Option<&str> {
        self.element(id)?
            .attributes
            .iter()
            .find(|a| a.namespace.is_none() && a.local == local)
            .map(|a| a.value.as_str())
    }

    /// The character data of every text descendant of `id`, in document order.
    pub(crate) fn text_content(&self, id: NodeId) -> String {
        let mut text = String::new();
        let mut pending = vec![id];
        while let Some(node) = pending.pop() {
            match &self.nodes[node.0].kind {
                Kind::Text(chars) => text.push_str(chars),
                Kind::Element(_) | Kind::Document => {
                    pending.extend(self.nodes[node.0].children.iter().rev());
                }
                Kind::Comment(_) | Kind::Pi { .. } => {}
            }
        }
        text
    }

    /// The node as it is written in the document.
    pub(crate) fn source(&self, id: NodeId) -> &str {
        &self.text[self.nodes[id.0].span.clone()]
    }

    /// The byte of the file where the node starts.
    pub(crate) fn byte_offset(&self, id: NodeId) -> usize {
        self.encoding
            .offset(&self.text[..self.nodes[id.0].span.start], self.mark)
    }

    /// Each identifier value with the one element that has it; `None` when several have it.
    pub(crate) fn identifiers(&self) -> HashMap<&str, Option<NodeId>> {
        let mut index: HashMap<&str, Option<NodeId>> = HashMap::new();
        for id in self.elements() {
            let Some(element) = self.element(id) else {
                continue;
            };
            for value in element.identifiers() {
                index
                    .entry(value)
                    .and_modify(|found| {
                        if *found != Some(id) {
                            *found = None;
                        }
                    })
                    .or_insert(Some(id));
            }
        }
        index
    }
}
