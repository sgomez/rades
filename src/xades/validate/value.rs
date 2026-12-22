//! The signature value over the canonical `ds:SignedInfo`.

use super::algorithm::scheme;
use crate::certificate::PublicKey;
use crate::validation::{FindingKind, Material, Scheme, SignedObject, Verification, verify};
use crate::xades::Signature;
use crate::xml::{self, DSIG, NodeId};
use crate::{Certificate, ecdsa};

/// The value of `signature`, which is the element `node`, with the key of `certificate`. Without a
/// scheme rades computes there is nothing to verify with: [`judge`](super::algorithm::judge) says so.
pub(super) fn check(
    xml: &xml::Document,
    signature: &Signature,
    node: NodeId,
    certificate: &Certificate,
    budget: &xml::Budget,
) -> Option<FindingKind> {
    let unsupported = |algorithm| FindingKind::UnsupportedAlgorithm {
        material: Material::SignatureValue,
        algorithm,
    };
    let scheme = scheme(signature).ok()?;
    let signed_info = xml.child(node, DSIG, "SignedInfo")?;
    let signed_info = match xml.canonical_signed_info_within(signed_info, budget) {
        Ok(octets) => octets,
        Err(reason) => {
            let method = reason.unsupported_transform();
            return Some(match method {
                Some(method) => unsupported(method.to_owned()),
                None => FindingKind::WorkLimitReached {
                    object: SignedObject::SignedInfo,
                },
            });
        }
    };
    let value = signature.signature_value().unwrap_or_default();
    let value = match (scheme, certificate.public_key()) {
        // A value that is not `R ‖ S` at the width of the curve becomes an empty one, which never
        // verifies.
        (Scheme::Ecdsa(_), Ok(PublicKey::Ec { curve })) => {
            ecdsa::from_raw(value, curve.order_len()).unwrap_or_default()
        }
        _ => value.to_vec(),
    };
    match verify(certificate, scheme, &signed_info, &value) {
        Verification::Verified => None,
        Verification::Failed => Some(FindingKind::SigCryptoFailure),
        Verification::Unsupported(oid) => Some(unsupported(oid.to_string())),
    }
}
