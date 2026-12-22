//! The references of a signature against the digests it carries.

use std::collections::HashMap;

use super::algorithm::hash_function;
use crate::validation::{Context, FindingKind, SignedObject};
use crate::xades::{Signature, read, uri};
use crate::xml::{self, Canonicalization, NodeId};

/// The references of a signature, each by its position.
pub(super) struct References<'a> {
    xml: &'a xml::Document,
    signature: &'a Signature,
    node: NodeId,
    nodes: Vec<NodeId>,
    context: &'a Context<'a>,
    /// Whether only one is to something outside the document.
    single: bool,
}

impl<'a> References<'a> {
    /// Those of `signature`, which is the element `node`.
    pub(super) fn new(
        xml: &'a xml::Document,
        signature: &'a Signature,
        node: NodeId,
        context: &'a Context<'a>,
    ) -> Self {
        let external = signature
            .references()
            .iter()
            .filter(|r| is_external(r.uri()));
        Self {
            xml,
            signature,
            node,
            nodes: read::references(xml, node).collect(),
            context,
            single: external.count() == 1,
        }
    }

    /// What each reaches, against its digest. Of a digest rades does not compute,
    /// [`judge`](super::algorithm::judge) says so.
    pub(super) fn check(&self) -> Vec<FindingKind> {
        let references = self.signature.references().iter().enumerate();
        references
            .filter_map(|(position, reference)| {
                let object = self.object(position);
                let Some(octets) = self.output(position, &Canonicalization::default()) else {
                    return Some(FindingKind::SignedDataNotFound { object });
                };
                let digest = hash_function(reference.digest_method())
                    .ok()?
                    .digest(&octets);
                (reference.digest_value() != Some(&digest[..]))
                    .then_some(FindingKind::HashFailure { object })
            })
            .collect()
    }

    /// The octets one yields, a node set being written with `c14n`; `None` if they are not known.
    pub(super) fn output(&self, position: usize, c14n: &Canonicalization) -> Option<Vec<u8>> {
        let uri = self.signature.references()[position].uri();
        let node = self.nodes[position];
        if is_external(uri) {
            let content = self.context.document(uri, self.single)?;
            self.xml.external_output_as(node, content, c14n).ok()
        } else {
            self.xml.reference_output_as(node, c14n).ok()
        }
    }

    /// What one points at.
    pub(super) fn object(&self, position: usize) -> SignedObject {
        match self.signature.references()[position].uri() {
            Some(uri) => SignedObject::Reference {
                uri: uri.to_owned(),
            },
            None => SignedObject::Content,
        }
    }

    /// The position of each `Id` that no other element of the document has.
    pub(super) fn positions(&self) -> HashMap<&str, usize> {
        let identifiers = self.xml.identifiers();
        let nodes = self.nodes.iter().enumerate();
        nodes
            .filter_map(|(position, &node)| {
                let id = self.xml.attribute(node, "Id")?;
                (identifiers.get(id) == Some(&Some(node))).then_some((id, position))
            })
            .collect()
    }

    /// Those that do not point at the signed properties of the signature, whatever type they say.
    pub(super) fn but_signed_properties(&self) -> impl Iterator<Item = usize> + '_ {
        let qualifying = read::qualifying_properties(self.xml, self.node);
        let is_signed_properties = move |target| {
            self.xml.is(target, uri::XADES, "SignedProperties")
                && self.xml.parent(target) == qualifying
        };
        (0..self.nodes.len()).filter(move |&position| {
            let target = self.xml.reference_target(self.nodes[position]);
            !target.is_some_and(is_signed_properties)
        })
    }
}

/// Whether `uri` names something outside the document; without one, the signer and the verifier
/// agree on what it is.
fn is_external(uri: Option<&str>) -> bool {
    uri.is_none_or(|uri| !uri.is_empty() && !uri.starts_with('#'))
}
