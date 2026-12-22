//! The signature value over the canonical `ds:SignedInfo`.

use super::algorithm::scheme;
use crate::validation::{
    Digested, EllipticCurve, FindingKind, Material, Scheme, SignedObject, Verification, verify,
};
use crate::xades::Signature;
use crate::xml::{self, DSIG, NodeId, Unevaluable};
use crate::{Certificate, ecdsa};

/// The value of `signature`, which is the element `node`, with the key of `certificate`. Without a
/// scheme and a canonicalization rades computes there is nothing to verify:
/// [`judge`](super::algorithm::judge) says so.
pub(super) fn check(
    xml: &xml::Document,
    signature: &Signature,
    node: NodeId,
    certificate: &Certificate,
    budget: &xml::Budget,
) -> Option<FindingKind> {
    let scheme = scheme(signature).ok()?;
    let signed_info = xml.child(node, DSIG, "SignedInfo")?;
    let signed_info = match xml.canonical_signed_info_within(signed_info, budget) {
        Ok(octets) => octets,
        Err(Unevaluable::WorkLimit) => {
            let object = SignedObject::SignedInfo;
            return Some(FindingKind::WorkLimitReached { object });
        }
        Err(_) => return None,
    };
    let value = signature.signature_value().unwrap_or_default();
    let curve = certificate.public_key().ok().and_then(EllipticCurve::of);
    let value = match (scheme, curve) {
        // A value that is not `R ‖ S` at the width of the curve becomes an empty one, which never
        // verifies.
        (Scheme::Ecdsa(_), Some(Ok(curve))) => {
            ecdsa::from_raw(value, curve.order_len()).unwrap_or_default()
        }
        _ => value.to_vec(),
    };
    match verify(certificate, scheme, &Digested::new(&signed_info), &value) {
        Verification::Verified => None,
        Verification::Failed => Some(FindingKind::SigCryptoFailure),
        Verification::Unsupported(oid) => Some(FindingKind::UnsupportedAlgorithm {
            material: Material::SignatureValue,
            algorithm: oid.to_string(),
        }),
    }
}
