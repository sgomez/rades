//! Whether what a reference points at is in the signature that has it, whatever the document around.

use std::collections::HashSet;

use super::{DSIG, dsig, is_xades, references};
use crate::xml::{self, NodeId};

/// Whether `target` is a `ds:Object` of `signature` or in one, but not in its qualifying
/// properties nor in a `ds:Object` further inside, which may be of another signature.
pub(in crate::xades) fn is_in_object(
    xml: &xml::Document,
    signature: NodeId,
    target: NodeId,
) -> bool {
    path(xml, signature, target).is_some_and(|path| {
        xml.is(path[0], DSIG, "Object")
            && path[1..].iter().all(|&node| !xml.is(node, DSIG, "Object"))
            && path.get(1).is_none_or(|&node| !is_qualifying(xml, node))
    })
}

/// Whether `target` is content rather than a part of `signature` itself: its `ds:SignedInfo`,
/// value, `ds:KeyInfo` or qualifying properties, or the `ds:Object` that only holds these.
pub(in crate::xades) fn is_content(xml: &xml::Document, signature: NodeId, target: NodeId) -> bool {
    let Some(path) = path(xml, signature, target) else {
        return true;
    };
    let is_qualifying = |node| is_qualifying(xml, node);
    xml.is(path[0], DSIG, "Object")
        && match path.get(1) {
            Some(&node) => !is_qualifying(node),
            None => {
                xml.child_elements(target).next().is_none()
                    || !xml.child_elements(target).all(is_qualifying)
            }
        }
}

/// Whether references of `signature` reach all the `SignedProperties` of its `qualifying`
/// properties.
pub(super) fn are_properties_signed(
    xml: &xml::Document,
    signature: NodeId,
    qualifying: NodeId,
) -> bool {
    let reached = reached(xml, signature);
    let mut properties = xml
        .child_elements(qualifying)
        .filter(|&node| is_xades(xml, node, "SignedProperties"))
        .peekable();
    properties.peek().is_some() && properties.all(|node| is_reached(xml, &reached, node))
}

/// The `ds:Reference`s of each `ds:Manifest` in `signature` that its references reach; those of a
/// manifest that only a manifest reaches are left out.
pub(in crate::xades) fn manifest_members(xml: &xml::Document, signature: NodeId) -> Vec<NodeId> {
    let reached = reached(xml, signature);
    let in_objects = xml
        .children_named(signature, DSIG, "Object")
        .flat_map(|object| xml.children_named(object, DSIG, "Manifest"));
    // One further inside an object is found when a reference names it.
    let named = references(xml, signature)
        .filter_map(|reference| xml.reference_target(reference))
        .filter(|&target| xml.is(target, DSIG, "Manifest") && is_in_object(xml, signature, target));
    let mut seen = HashSet::new();
    in_objects
        .chain(named)
        .filter(|&manifest| is_reached(xml, &reached, manifest) && seen.insert(manifest))
        .flat_map(|manifest| xml.children_named(manifest, DSIG, "Reference"))
        .collect()
}

/// What the references of `signature` point at whole. One with a transform that is not a
/// canonicalization may leave parts out.
fn reached(xml: &xml::Document, signature: NodeId) -> HashSet<NodeId> {
    references(xml, signature)
        .filter(|&reference| {
            let transforms = dsig::reference(xml, reference);
            let mut transforms = transforms.transforms().iter();
            transforms.all(|t| matches!(t, dsig::Transform::Canonicalization { .. }))
        })
        .filter_map(|reference| xml.reference_target(reference))
        .collect()
}

/// Whether `node` or an ancestor of it is in `reached`.
fn is_reached(xml: &xml::Document, reached: &HashSet<NodeId>, node: NodeId) -> bool {
    std::iter::once(node)
        .chain(xml.ancestors(node))
        .any(|node| reached.contains(&node))
}

/// The nodes from the child of `signature` that holds `target` down to `target`, `None` if it is
/// outside.
fn path(xml: &xml::Document, signature: NodeId, target: NodeId) -> Option<Vec<NodeId>> {
    let mut path = vec![target];
    for node in xml.ancestors(target) {
        if node == signature {
            path.reverse();
            return Some(path);
        }
        path.push(node);
    }
    None
}

fn is_qualifying(xml: &xml::Document, node: NodeId) -> bool {
    is_xades(xml, node, "QualifyingProperties")
}
