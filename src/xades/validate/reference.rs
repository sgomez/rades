//! The references of a signature against the digests it carries.

use super::algorithm::hash_function;
use crate::validation::{Context, FindingKind, FormatFault, Material, SignedObject};
use crate::xades::{Reference, Signature, Transform, read, uri};
use crate::xml::{self, NodeId, Unevaluable};

/// What each reference of `signature`, which is the element `node`, reaches, against its digest,
/// and whether any of them reaches content.
pub(super) fn check(
    xml: &xml::Document,
    signature: &Signature,
    node: NodeId,
    context: &Context<'_>,
    budget: &xml::Budget,
) -> Vec<FindingKind> {
    let references = signature.references();
    let single = references.iter().filter(|r| is_external(r.uri())).count() == 1;
    let mut kinds = Vec::new();
    let mut reaches_content = false;
    for (reference, element) in references.iter().zip(read::references(xml, node)) {
        let target = xml.reference_target(element);
        let is_foreign = is_typed_as_object(reference)
            && match target {
                Some(target) => !read::is_in_object(xml, node, target),
                None => is_external(reference.uri()),
            };
        if is_foreign {
            reaches_content = true;
            let object = object(reference);
            kinds.push(FindingKind::SignedDataNotFound { object });
            continue;
        }
        let document = is_external(reference.uri())
            .then(|| context.document(reference.uri(), single))
            .flatten();
        let output = match document {
            Some(document) => xml.external_output(element, document, budget),
            None => xml.reference_output_within(element, budget),
        };
        // An empty file is content; what a filter leaves empty is not.
        let is_filtered_out = target.is_some()
            && output.as_ref().is_ok_and(Vec::is_empty)
            && !reference.transforms().contains(&Transform::Base64);
        reaches_content |= !is_typed_as_properties(reference)
            && !is_filtered_out
            && target.is_none_or(|target| read::is_content(xml, node, target));
        kinds.extend(judge(reference, output));
    }
    if !reaches_content {
        let object = SignedObject::Content;
        kinds.push(FindingKind::SignedDataNotFound { object });
    }
    kinds
}

/// Of a digest rades does not compute, [`judge`](super::algorithm::judge) says so.
fn judge(reference: &Reference, output: Result<Vec<u8>, Unevaluable>) -> Option<FindingKind> {
    let hash = hash_function(reference.digest_method()).ok();
    let object = object(reference);
    let octets = match output {
        Ok(octets) => octets,
        // Octets that no longer decode are not those that were signed.
        Err(
            Unevaluable::EnvelopedInOwnSignature | Unevaluable::Base64 | Unevaluable::Malformed,
        ) => {
            return hash.map(|_| FindingKind::HashFailure { object });
        }
        Err(Unevaluable::RepeatedId(_)) => {
            let uri = reference.uri().unwrap_or_default().to_owned();
            let fault = FormatFault::RepeatedIdentifier { uri };
            return Some(FindingKind::FormatFailure { fault });
        }
        Err(Unevaluable::WorkLimit) => return Some(FindingKind::WorkLimitReached { object }),
        Err(reason) => {
            return Some(match reason.unsupported_transform() {
                Some(algorithm) => FindingKind::UnsupportedAlgorithm {
                    material: Material::Transform,
                    algorithm: algorithm.to_owned(),
                },
                None => FindingKind::SignedDataNotFound { object },
            });
        }
    };
    let digest = hash?.digest(&octets);
    (reference.digest_value() != Some(&digest[..])).then_some(FindingKind::HashFailure { object })
}

fn object(reference: &Reference) -> SignedObject {
    match reference.uri() {
        Some(uri) => SignedObject::Reference {
            uri: uri.to_owned(),
        },
        None => SignedObject::Content,
    }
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

/// Whether `uri` names something outside the document; without one, the signer and the verifier
/// agree on what it is.
fn is_external(uri: Option<&str>) -> bool {
    uri.is_none_or(|uri| !uri.is_empty() && !uri.starts_with('#'))
}
