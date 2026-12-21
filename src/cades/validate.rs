//! Basic validation of a decoded signature.

use std::time::Duration;

use super::{CertId, DecodedSignature, Signer, SigningCertificate};
use crate::ObjectIdentifier;
use crate::validation::{
    Context, FindingKind, HashFunction, Material, ReadAlgorithm, Scheme, SignatureReport,
    SignatureSummary, SignedObject, ValidationReport, Verification, judge_certificate,
    judge_digest, judge_value, signature_scheme, verify,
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
            algorithm: ReadAlgorithm::new(self.scheme(), self.certificate()),
        }
    }

    fn scheme(&self) -> Result<Scheme, ObjectIdentifier> {
        let signature = self.signature_algorithm();
        let digest = self.digest_algorithm().oid();
        signature_scheme(signature.oid(), signature.parameters(), Some(digest))
    }
}

/// The report of a signer of `object`, whose bytes are `None` if nobody gave them.
fn report(
    signer: &Signer,
    object: &SignedObject,
    bytes: Option<&[u8]>,
    context: &Context<'_>,
) -> SignatureReport {
    let mut kinds = Vec::new();
    kinds.extend(check_digest(signer, object, bytes));
    kinds.extend(check_value(signer, bytes));
    kinds.extend(judge_algorithms(signer, context.now()));
    kinds.push(FindingKind::NoCertificateChainFound);
    SignatureReport {
        summary: signer.summary(),
        findings: kinds
            .into_iter()
            .map(|kind| context.finding(kind))
            .collect(),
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
    let algorithm = HashFunction::from_oid(signer.digest_algorithm().oid())?;
    let same = signer.message_digest() == Some(algorithm.digest(bytes).as_slice());
    (!same).then(|| FindingKind::HashFailure {
        object: object.clone(),
    })
}

/// Without a scheme rades computes there is nothing to verify with: [`judge_algorithms`] says so.
fn check_value(signer: &Signer, bytes: Option<&[u8]>) -> Option<FindingKind> {
    let Some(certificate) = signer.certificate() else {
        return Some(FindingKind::NoSigningCertificateFound);
    };
    let covered = signer.signed_attributes_der.as_deref().or(bytes)?;
    let scheme = signer.scheme().ok()?;
    match verify(certificate, scheme, covered, signer.signature_value()) {
        Verification::Verified => None,
        Verification::Failed => Some(FindingKind::SigCryptoFailure),
        Verification::Unsupported(oid) => Some(FindingKind::UnsupportedAlgorithm {
            material: Material::SignatureValue,
            algorithm: oid.to_string(),
        }),
    }
}

/// What the algorithm of each piece of material is worth at `now`, whether or not it was checked.
fn judge_algorithms(signer: &Signer, now: Duration) -> Vec<FindingKind> {
    let certificate = signer.certificate();
    let mut kinds = judge_value(signer.scheme(), certificate, now);
    if signer.signed_attributes_der.is_some() {
        let oid = signer.digest_algorithm().oid();
        kinds.extend(judge_digest(oid, Material::MessageDigest, now));
    }
    // The first identifier is the signing certificate's; the others are of its chain.
    if let Some(SigningCertificate::V1(ids) | SigningCertificate::V2(ids)) =
        signer.signing_certificate()
    {
        let judge = |id: &CertId| {
            let oid = id.hash_algorithm().oid();
            judge_digest(oid, Material::SigningCertificateReference, now)
        };
        kinds.extend(ids.first().and_then(judge));
    }
    if let Some(certificate) = certificate {
        kinds.extend(judge_certificate(certificate, now));
    }
    kinds
}
