//! The references of a signature against the digests it carries.

use super::algorithm::hash_function;
use crate::validation::{FindingKind, SignedObject};
use crate::xades::{Signature, read};
use crate::xml::{self, NodeId};

/// What each reference of `signature`, which is the element `node`, reaches, against its digest.
/// Of a digest rades does not compute, [`judge`](super::algorithm::judge) says so.
pub(super) fn check(xml: &xml::Document, signature: &Signature, node: NodeId) -> Vec<FindingKind> {
    let references = signature.references().iter();
    references
        .zip(read::references(xml, node))
        .filter_map(|(reference, node)| {
            let object = match reference.uri() {
                Some(uri) => SignedObject::Reference {
                    uri: uri.to_owned(),
                },
                None => SignedObject::Content,
            };
            let Ok(octets) = xml.reference_output(node) else {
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
