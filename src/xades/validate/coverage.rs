//! What a signature leaves out of its document, after its transforms.

use std::cell::RefCell;
use std::collections::HashMap;

use crate::xades::read::{LocatedElement, is_xades};
use crate::xml::{self, DSIG, Extent, NodeId};

/// Octets of the budget that a walk over one node takes.
const WALKED: usize = 16;
/// Octets of the budget that listing one element takes, more than its size in memory.
const LISTED: usize = 1024;

/// What the signatures of one document share.
pub(super) struct Elements<'a> {
    xml: &'a xml::Document,
    offsets: Vec<usize>,
    own_text: Vec<bool>,
    located: RefCell<HashMap<NodeId, LocatedElement>>,
    /// Apart from that of the references, whose findings a long list must not change.
    budget: xml::Budget,
}

impl<'a> Elements<'a> {
    pub(super) fn of(xml: &'a xml::Document) -> Self {
        Self {
            xml,
            offsets: xml.byte_offsets(),
            own_text: xml.own_text(),
            located: RefCell::default(),
            budget: xml::Budget::of(xml, 0),
        }
    }

    pub(super) fn xml(&self) -> &'a xml::Document {
        self.xml
    }

    pub(super) fn located(&self, node: NodeId) -> LocatedElement {
        let mut located = self.located.borrow_mut();
        let element = located
            .entry(node)
            .or_insert_with(|| LocatedElement::new(self.xml, node, self.offsets[node.index()]));
        element.clone()
    }
}

/// The elements one signature covers.
pub(super) struct Covered<'a> {
    elements: &'a Elements<'a>,
    /// By the index of each node; `None` if there is no work left for them.
    nodes: Option<Vec<bool>>,
}

/// Where in a signature an element is.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Place {
    /// Outside, or in one of its objects.
    Content,
    /// A `ds:Object` of it.
    Object,
    /// In a part that is not content.
    Own,
}

impl<'a> Covered<'a> {
    pub(super) fn new(elements: &'a Elements<'a>) -> Self {
        let count = elements.xml.node_count();
        let has_work = elements.budget.spend(count.saturating_mul(WALKED)).is_ok();
        Self {
            elements,
            nodes: has_work.then(|| vec![false; count]),
        }
    }

    pub(super) fn add(&mut self, extent: &Extent) {
        if let Some(nodes) = &mut self.nodes {
            for node in extent.covered(self.elements.xml) {
                nodes[node.index()] = true;
            }
        }
    }

    /// The largest elements that `signature` leaves out, or the root if there is no work left to
    /// tell.
    pub(super) fn uncovered(self, signature: NodeId) -> Vec<LocatedElement> {
        let Elements { xml, budget, .. } = self.elements;
        let nodes = self.nodes.and_then(|covered| {
            let nodes = uncovered(xml, &covered, &self.elements.own_text, signature);
            let work = nodes.len().saturating_mul(LISTED);
            budget.spend(work).is_ok().then_some(nodes)
        });
        let nodes = nodes.unwrap_or_else(|| vec![xml.root()]);
        let located = nodes.into_iter().map(|node| self.elements.located(node));
        located.collect()
    }
}

/// Those of [`Covered::uncovered`], `covered` and `own_text` being by the index of each node.
fn uncovered(
    xml: &xml::Document,
    covered: &[bool],
    own_text: &[bool],
    signature: NodeId,
) -> Vec<NodeId> {
    // Whether an element holds a covered one or the signature.
    let mut is_partial = vec![false; covered.len()];
    for id in xml.elements().collect::<Vec<_>>().into_iter().rev() {
        if let Some(parent) = xml.parent(id) {
            is_partial[parent.index()] |=
                covered[id.index()] || is_partial[id.index()] || id == signature;
        }
    }
    let mut uncovered = Vec::new();
    let mut pending = vec![(xml.root(), Place::Content)];
    while let Some((id, place)) = pending.pop() {
        let is_signature = xml.is(id, DSIG, "Signature");
        if !is_signature && place != Place::Own && !covered[id.index()] {
            let is_split = is_partial[id.index()]
                || place == Place::Object && xml.child_elements(id).any(|c| is_qualifying(xml, c));
            if !is_split || own_text[id.index()] {
                uncovered.push(id);
            }
            if !is_split {
                continue;
            }
        }
        let place_of = |child| match place {
            _ if is_signature => part(xml, child),
            Place::Object if is_qualifying(xml, child) => Place::Own,
            Place::Own => Place::Own,
            _ => Place::Content,
        };
        let children: Vec<_> = xml.child_elements(id).map(|c| (c, place_of(c))).collect();
        pending.extend(children.into_iter().rev());
    }
    uncovered
}

/// Where the child `id` of a `ds:Signature` is.
fn part(xml: &xml::Document, id: NodeId) -> Place {
    let own = ["SignedInfo", "SignatureValue", "KeyInfo"];
    if xml.is(id, DSIG, "Object") {
        Place::Object
    } else if own.iter().any(|name| xml.is(id, DSIG, name)) {
        Place::Own
    } else {
        Place::Content
    }
}

fn is_qualifying(xml: &xml::Document, id: NodeId) -> bool {
    is_xades(xml, id, "QualifyingProperties")
}
