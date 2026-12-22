//! What of a document the octets of a reference come from, after its transforms.

use super::c14n::NodeSet;
use super::tree::{Document, NodeId};

/// The nodes of a document that a reference digests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Extent {
    set: NodeSet,
    kept: Kept,
}

/// What of its nodes the octets still tell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kept {
    Elements,
    /// Their text, decoded from Base64.
    Text,
    /// A part that no node stands for.
    Unknown,
}

/// The octets of a reference, and the nodes they come from unless it is an external one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Output {
    pub(crate) octets: Vec<u8>,
    pub(crate) extent: Option<Extent>,
}

impl Extent {
    pub(super) fn new(set: NodeSet) -> Self {
        Self {
            set,
            kept: Kept::Elements,
        }
    }

    /// Takes `set` as what is left of the document itself.
    pub(super) fn replace(&mut self, set: &NodeSet) {
        self.set = set.clone();
    }

    /// Leaves out of the nodes of `original` what `set` does of `parsed`, which is their canonical
    /// form read again and so has the same elements in the same order.
    pub(super) fn narrow(&mut self, original: &Document, parsed: &Document, set: &NodeSet) {
        if set.excluded.is_empty() {
            return;
        }
        if self.kept != Kept::Elements {
            self.kept = Kept::Unknown;
            return;
        }
        let elements = self.elements(original);
        let pairs = parsed.elements().zip(elements);
        let excluded = pairs.filter(|(element, _)| set.excluded.contains(element));
        let excluded: Vec<_> = excluded.map(|(_, element)| element).collect();
        self.set.excluded.extend(excluded);
    }

    /// Keeps the text alone.
    pub(super) fn decode(&mut self) {
        if self.kept == Kept::Elements {
            self.kept = Kept::Text;
        }
    }

    /// What the reference points at in `document`, unless its transforms leave nothing of it.
    pub(crate) fn target(&self, document: &Document) -> Option<NodeId> {
        let apex = self.set.apex;
        let top = self.top(document);
        let is_left_out = std::iter::once(top)
            .chain(document.ancestors(top))
            .any(|node| self.set.excluded.contains(&node));
        (!is_left_out).then_some(apex)
    }

    /// The elements of `document` that a change of the octets would show a change in.
    pub(crate) fn covered(&self, document: &Document) -> Vec<NodeId> {
        match self.kept {
            _ if self.target(document).is_none() => Vec::new(),
            Kept::Elements => self.elements(document),
            Kept::Text => vec![self.top(document)],
            Kept::Unknown => Vec::new(),
        }
    }

    /// The largest element in the set.
    fn top(&self, document: &Document) -> NodeId {
        match self.set.apex {
            Document::NODE => document.root(),
            apex => apex,
        }
    }

    /// Every element in the set, in document order.
    fn elements(&self, document: &Document) -> Vec<NodeId> {
        let mut elements = Vec::new();
        let mut pending = vec![self.top(document)];
        while let Some(node) = pending.pop() {
            if self.set.excluded.contains(&node) || document.element(node).is_none() {
                continue;
            }
            elements.push(node);
            pending.extend(document.children(node).iter().rev());
        }
        elements
    }
}
