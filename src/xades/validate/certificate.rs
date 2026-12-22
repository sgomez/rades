//! The signing certificate, against what the signed properties say of it.

use der::Encode;

use super::algorithm::hash_function;
use crate::Certificate;
use crate::validation::FindingKind;
use crate::xades::{CertificateReference, Signature};

/// The certificate of `KeyInfo` that the signed digest names or, failing it, the first.
pub(super) fn signer(signature: &Signature) -> Option<&Certificate> {
    let certificates = signature.certificates();
    reference(signature)
        .and_then(|reference| {
            certificates
                .iter()
                .find(|certificate| binds(reference, certificate) == Some(true))
        })
        .or_else(|| certificates.first())
}

/// What the signed properties say of the signing certificate, `certificate` if there is one.
pub(super) fn check(signature: &Signature, certificate: Option<&Certificate>) -> Vec<FindingKind> {
    let reference = reference(signature);
    let mut kinds = Vec::new();
    if reference.is_none() {
        kinds.push(FindingKind::NoSigningCertificateReference);
    }
    let is_found = certificate.is_some_and(|certificate| {
        reference.is_none_or(|reference| binds(reference, certificate) != Some(false))
    });
    if !is_found {
        kinds.push(FindingKind::NoSigningCertificateFound);
    }
    kinds
}

/// The signed digest of the signing certificate: of several, the first. One that no reference
/// reaches is not signed.
pub(super) fn reference(signature: &Signature) -> Option<&CertificateReference> {
    signature
        .claims()?
        .signing_certificate()?
        .certificates()
        .first()
}

/// `None` if rades does not compute the digest.
fn binds(reference: &CertificateReference, certificate: &Certificate) -> Option<bool> {
    let hash = hash_function(reference.digest_method()).ok()?;
    let der = certificate.inner().to_der().ok()?;
    Some(reference.digest() == Some(&hash.digest(&der)[..]))
}
