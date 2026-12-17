//! The content of a document that no reference of any signature points at.

use super::{DSIG, is_xades};
use crate::xml::{self, NodeId};

/// An element no signature's reference points at, nor any of its ancestors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UncoveredElement {
    name: String,
    namespace: Option<String>,
    offset: usize,
}

impl UncoveredElement {
    /// The qualified name, as written.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The namespace of the element.
    #[must_use]
    pub fn namespace(&self) -> Option<&str> {
        self.namespace.as_deref()
    }

    /// The byte of the file where the element starts.
    #[must_use]
    pub fn offset(&self) -> usize {
        self.offset
    }
}

/// The largest elements outside what the references of every signature point at, before any
/// transform; a signature's own `SignedInfo`, `SignatureValue`, `KeyInfo` and qualifying
/// properties are not content.
pub(in crate::xades) fn uncovered(xml: &xml::Document) -> Vec<UncoveredElement> {
    let identifiers = xml.identifiers();
    let size = xml.node_count();
    let mut covered = vec![false; size];
    for reference in xml
        .elements()
        .filter(|&id| xml.is(id, DSIG, "Reference"))
        .filter(|&id| {
            xml.parent(id)
                .is_some_and(|p| xml.is(p, DSIG, "SignedInfo"))
        })
    {
        let target = match xml.attribute(reference, "URI") {
            Some("" | "#xpointer(/)") => Some(NodeId::DOCUMENT),
            Some(uri) => uri
                .strip_prefix('#')
                .map(|fragment| xpointer_id(fragment).unwrap_or(fragment))
                .and_then(|id| identifiers.get(id).copied().flatten()),
            None => None,
        };
        if let Some(target) = target {
            covered[target.index()] = true;
        }
    }
    let mut below = vec![false; size];
    for id in xml.elements().collect::<Vec<_>>().into_iter().rev() {
        if let Some(parent) = xml.parent(id) {
            below[parent.index()] |= covered[id.index()] || below[id.index()];
        }
    }
    let mut uncovered = Vec::new();
    let mut pending: Vec<NodeId> = xml.child_elements(NodeId::DOCUMENT).collect();
    if covered[NodeId::DOCUMENT.index()] {
        pending.clear();
    }
    while let Some(id) = pending.pop() {
        if covered[id.index()] || is_qualifying_properties(xml, id) {
            continue;
        }
        if xml.is(id, DSIG, "Signature") {
            pending.extend(
                xml.children_named(id, DSIG, "Object")
                    .collect::<Vec<_>>()
                    .into_iter()
                    .rev(),
            );
        } else if below[id.index()] {
            pending.extend(xml.child_elements(id).collect::<Vec<_>>().into_iter().rev());
        } else {
            let element = xml.element(id).expect("an element");
            let name = if element.prefix.is_empty() {
                element.local.clone()
            } else {
                format!("{}:{}", element.prefix, element.local)
            };
            uncovered.push(UncoveredElement {
                name,
                namespace: element.namespace.clone(),
                offset: xml.byte_offset(id),
            });
        }
    }
    uncovered
}

/// `X` of `xpointer(id('X'))` or `xpointer(id("X"))`.
fn xpointer_id(fragment: &str) -> Option<&str> {
    let quoted = fragment.strip_prefix("xpointer(id(")?.strip_suffix("))")?;
    quoted
        .strip_prefix('\'')
        .and_then(|q| q.strip_suffix('\''))
        .or_else(|| quoted.strip_prefix('"').and_then(|q| q.strip_suffix('"')))
}

fn is_qualifying_properties(xml: &xml::Document, id: NodeId) -> bool {
    is_xades(xml, id, "QualifyingProperties")
        && xml.parent(id).is_some_and(|p| xml.is(p, DSIG, "Object"))
}
