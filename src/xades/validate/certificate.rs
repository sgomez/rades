//! The signing certificate, against what the signed properties say of it.

mod name;

use der::Decode;

use super::algorithm::hash_function;
use crate::Certificate;
use crate::cms;
use crate::validation::{FindingKind, HashFunction};
use crate::xades::{CertificateReference, IssuerSerial, Signature};

/// The certificate of `KeyInfo` or `CertificateValues` that the signed digest names or, failing
/// it, the first of `KeyInfo`.
pub(super) fn signer(signature: &Signature) -> Option<&Certificate> {
    let certificates = signature.certificates();
    reference(signature)
        .and_then(|reference| {
            certificates
                .iter()
                .chain(signature.certificate_values())
                .find(|certificate| binds(reference, certificate) == Some(true))
        })
        .or_else(|| certificates.first())
}

/// The signed digest of the signing certificate, `None` if rades does not compute it.
pub(super) fn referenced(signature: &Signature) -> Option<(HashFunction, &[u8])> {
    let reference = reference(signature)?;
    let hash = hash_function(reference.digest_method()).ok()?;
    Some((hash, reference.digest()?))
}

/// What the signed properties say of the signing certificate, `certificate` if there is one.
pub(super) fn check(signature: &Signature, certificate: Option<&Certificate>) -> Vec<FindingKind> {
    let reference = reference(signature);
    let mut kinds = Vec::new();
    if reference.is_none() {
        kinds.push(FindingKind::NoSigningCertificateReference);
    }
    let claims = signature.claims();
    if claims.is_some_and(|signature| signature.signing_certificate_count() > 1) {
        kinds.push(FindingKind::SeveralSigningCertificateReferences);
    }
    let bound = certificate.and_then(|certificate| {
        let reference = reference?;
        Some((reference, certificate, binds(reference, certificate)))
    });
    if certificate.is_none() || matches!(bound, Some((_, _, Some(false)))) {
        kinds.push(FindingKind::NoSigningCertificateFound);
    }
    let mismatched = bound.is_some_and(|(reference, certificate, is_bound)| {
        let named = reference.issuer_serial();
        is_bound == Some(true) && named.is_some_and(|named| !names(named, certificate))
    });
    if mismatched {
        kinds.push(FindingKind::IssuerSerialMismatch);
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
    Some(reference.digest() == Some(&hash.digest(certificate.der())[..]))
}

/// Whether `named` is the issuer and serial number of `certificate`. A V2 value that does not
/// decode names nothing to compare with.
fn names(named: &IssuerSerial, certificate: &Certificate) -> bool {
    match named {
        IssuerSerial::Text { issuer, serial } => {
            name::is_issuer(issuer, certificate) && name::is_serial(serial, certificate)
        }
        IssuerSerial::Der(der) => der
            .as_deref()
            .and_then(|der| cms::IssuerSerial::from_der(der).ok())
            .is_none_or(|named| named.names(certificate)),
    }
}
