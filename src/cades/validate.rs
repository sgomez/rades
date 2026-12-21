//! Basic validation of a decoded signature.

use super::{DecodedSignature, Signer};
use crate::DigestAlgorithm;
use crate::validation::{
    Context, FindingKind, Material, SignatureReport, SignatureSummary, SignedObject,
    ValidationReport, Verification, acceptance, signature_scheme, verify,
};

impl DecodedSignature {
    /// Validates each signer, and its countersignatures, at the time of `context`: over the
    /// attached content or else the detached one of `context`.
    #[must_use]
    pub fn validate(&self, context: &Context<'_>) -> ValidationReport {
        let signed = self.content().or(context.content());
        ValidationReport::new(
            self.signers()
                .iter()
                .map(|signer| report(signer, &SignedObject::Content, signed, context))
                .collect(),
        )
    }
}

impl Signer {
    /// What the signer says of itself, without verifying it.
    #[must_use]
    pub fn summary(&self) -> SignatureSummary {
        SignatureSummary {
            signing_certificate: self.certificate().cloned(),
            claimed_signing_time: self
                .signing_time()
                .map(|time| time.date_time().unix_duration()),
        }
    }
}

/// The report of a signer of `object`, whose bytes are `None` if nobody gave them.
fn report(
    signer: &Signer,
    object: &SignedObject,
    bytes: Option<&[u8]>,
    context: &Context<'_>,
) -> SignatureReport {
    let kinds = [
        check_digest(signer, object, bytes),
        check_value(signer, bytes),
        Some(FindingKind::NoCertificateChainFound),
    ];
    let summary = signer.summary();
    let mut findings: Vec<_> = kinds
        .into_iter()
        .flatten()
        .map(|kind| context.finding(kind))
        .collect();
    findings.extend(acceptance(&summary, context));
    SignatureReport {
        summary,
        findings,
        countersignatures: signer
            .countersignatures()
            .iter()
            .map(|countersigner| {
                let covered = Some(signer.signature_value());
                report(
                    countersigner,
                    &SignedObject::CountersignedValue,
                    covered,
                    context,
                )
            })
            .collect(),
    }
}

/// Without signed attributes there is no digest to compare: the value covers the object.
fn check_digest(
    signer: &Signer,
    object: &SignedObject,
    bytes: Option<&[u8]>,
) -> Option<FindingKind> {
    let Some(bytes) = bytes else {
        return Some(FindingKind::SignedDataNotFound {
            object: object.clone(),
        });
    };
    signer.signed_attributes_der.as_ref()?;
    let oid = signer.digest_algorithm().oid();
    let Some(algorithm) = DigestAlgorithm::from_oid(oid) else {
        return Some(FindingKind::UnsupportedAlgorithm {
            material: Material::MessageDigest,
            algorithm: oid.to_string(),
        });
    };
    let same = signer.message_digest() == Some(algorithm.digest(bytes).as_slice());
    (!same).then(|| FindingKind::HashFailure {
        object: object.clone(),
    })
}

fn check_value(signer: &Signer, bytes: Option<&[u8]>) -> Option<FindingKind> {
    let Some(certificate) = signer.certificate() else {
        return Some(FindingKind::NoSigningCertificateFound);
    };
    let covered = signer.signed_attributes_der.as_deref().or(bytes)?;
    let outcome = match signature_scheme(signer.signature_algorithm(), signer.digest_algorithm()) {
        Ok(scheme) => verify(certificate, scheme, covered, signer.signature_value()),
        Err(oid) => Verification::Unsupported(oid),
    };
    match outcome {
        Verification::Verified => None,
        Verification::Failed => Some(FindingKind::SigCryptoFailure),
        Verification::Unsupported(oid) => Some(FindingKind::UnsupportedAlgorithm {
            material: Material::SignatureValue,
            algorithm: oid.to_string(),
        }),
    }
}
