//! The references of a signature against the digests it carries.

use super::algorithm::hash_function;
use crate::validation::{Context, FindingKind, SignedObject};
use crate::xades::{Signature, read};
use crate::xml::{self, NodeId};

/// What each reference of `signature`, which is the element `node`, reaches, against its digest.
/// Of a digest rades does not compute, [`judge`](super::algorithm::judge) says so.
pub(super) fn check(
    xml: &xml::Document,
    signature: &Signature,
    node: NodeId,
    context: &Context<'_>,
) -> Vec<FindingKind> {
    let references = signature.references().iter();
    let single = references.clone().filter(|r| is_external(r.uri())).count() == 1;
    references
        .zip(read::references(xml, node))
        .filter_map(|(reference, node)| {
            let object = match reference.uri() {
                Some(uri) => SignedObject::Reference {
                    uri: uri.to_owned(),
                },
                None => SignedObject::Content,
            };
            let output = if is_external(reference.uri()) {
                context
                    .document(reference.uri(), single)
                    .and_then(|content| xml.external_output(node, content).ok())
            } else {
                xml.reference_output(node).ok()
            };
            let Some(octets) = output else {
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

/// Whether `uri` names something outside the document; without one, the signer and the verifier
/// agree on what it is.
fn is_external(uri: Option<&str>) -> bool {
    uri.is_none_or(|uri| !uri.is_empty() && !uri.starts_with('#'))
}
