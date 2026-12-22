//! The references of a signature against the digests it carries.

use std::collections::HashMap;

use super::algorithm::hash_function;
use crate::validation::{Context, FindingKind, FormatFault, Material, SignedObject};
use crate::xades::{Reference, Signature, Transform, read, uri};
use crate::xml::{self, Canonicalization, NodeId, Unevaluable};

/// The references of a signature, each by its position.
pub(super) struct References<'a> {
    xml: &'a xml::Document,
    signature: &'a Signature,
    node: NodeId,
    nodes: Vec<NodeId>,
    context: &'a Context<'a>,
    budget: &'a xml::Budget,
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
        budget: &'a xml::Budget,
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
            budget,
            single: external.count() == 1,
        }
    }

    /// What each reaches, against its digest, and whether any of them reaches content. Of a digest
    /// rades does not compute, [`judge`](super::algorithm::judge) says so.
    pub(super) fn check(&self) -> Vec<FindingKind> {
        let mut kinds = Vec::new();
        let mut reaches_content = false;
        for (position, reference) in self.signature.references().iter().enumerate() {
            let hash = hash_function(reference.digest_method()).ok();
            let output = self.output(position, &Canonicalization::default());
            reaches_content |= self.is_to_content(position, output.as_deref().ok());
            kinds.extend(match output {
                Ok(octets) => hash.and_then(|hash| {
                    let is_intact = reference.digest_value() == Some(&hash.digest(&octets)[..]);
                    let object = self.object(position);
                    (!is_intact).then_some(FindingKind::HashFailure { object })
                }),
                Err(FindingKind::HashFailure { .. }) if hash.is_none() => None,
                Err(kind) => Some(kind),
            });
        }
        if !reaches_content {
            let object = SignedObject::Content;
            kinds.push(FindingKind::SignedDataNotFound { object });
        }
        kinds
    }

    /// Whether one that yields `output` is to more than the signature itself. Without any, it has a
    /// finding of its own.
    fn is_to_content(&self, position: usize, output: Option<&[u8]>) -> bool {
        let reference = &self.signature.references()[position];
        if is_typed_as_properties(reference) {
            return false;
        }
        let target = self.xml.reference_target(self.nodes[position]);
        let (Some(target), Some(output)) = (target, output) else {
            return true;
        };
        // An empty file is content; what a filter leaves empty is not.
        let is_filtered_out =
            output.is_empty() && !reference.transforms().contains(&Transform::Base64);
        !is_filtered_out && read::is_content(self.xml, self.node, target)
    }

    /// The octets one yields, a node set being written with `c14n`, or why they are not known.
    pub(super) fn output(
        &self,
        position: usize,
        c14n: &Canonicalization,
    ) -> Result<Vec<u8>, FindingKind> {
        let reference = &self.signature.references()[position];
        let node = self.nodes[position];
        let is_external = is_external(reference.uri());
        let is_foreign = match self.xml.reference_target(node) {
            Some(target) => !read::is_in_object(self.xml, self.node, target),
            None => is_external,
        };
        if is_foreign && is_typed_as_object(reference) {
            let object = self.object(position);
            return Err(FindingKind::SignedDataNotFound { object });
        }
        let document = is_external
            .then(|| self.context.document(reference.uri(), self.single))
            .flatten();
        let output = match document {
            Some(content) => self
                .xml
                .external_output_as(node, content, c14n, self.budget),
            None => self.xml.reference_output_as(node, c14n, self.budget),
        };
        output.map_err(|reason| self.fault(position, &reason))
    }

    /// The finding of a reference that has no octets because of `reason`.
    fn fault(&self, position: usize, reason: &Unevaluable) -> FindingKind {
        let object = self.object(position);
        if let Some(algorithm) = reason.unsupported_transform() {
            return FindingKind::UnsupportedAlgorithm {
                material: Material::Transform,
                algorithm: algorithm.to_owned(),
            };
        }
        match reason {
            // Octets that no longer decode are not those that were signed.
            Unevaluable::EnvelopedInOwnSignature | Unevaluable::Base64 | Unevaluable::Malformed => {
                FindingKind::HashFailure { object }
            }
            Unevaluable::RepeatedId(_) => {
                let uri = self.signature.references()[position].uri();
                let uri = uri.unwrap_or_default().to_owned();
                let fault = FormatFault::RepeatedIdentifier { uri };
                FindingKind::FormatFailure { fault }
            }
            Unevaluable::WorkLimit => FindingKind::WorkLimitReached { object },
            _ => FindingKind::SignedDataNotFound { object },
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

/// What such a reference points at has to be in its own signature.
fn is_typed_as_object(reference: &Reference) -> bool {
    matches!(
        reference.reference_type(),
        Some(uri::OBJECT | uri::MANIFEST)
    )
}

/// The type of the signed properties in every XAdES generation.
fn is_typed_as_properties(reference: &Reference) -> bool {
    reference
        .reference_type()
        .and_then(|kind| kind.strip_prefix("http://uri.etsi.org/01903"))
        .is_some_and(|rest| rest.ends_with("#SignedProperties"))
}
