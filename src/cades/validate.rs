//! Basic validation of a decoded signature.

use super::decode::TimeStamps;
use super::{CertId, DecodedSignature, Signer, SigningCertificate};
use crate::cms::read::ID_SIGNING_CERTIFICATE;
use crate::cms::{ID_CONTENT_TYPE, ID_SIGNING_CERTIFICATE_V2};
use crate::validation::{
    Context, FindingKind, FormatFault, Material, SignatureReport, SignatureSummary, SignedObject,
    TimeStampReport, ValidationReport, Verification, acceptance, judge_other, judge_token,
    signature_scheme, verify,
};
use crate::{Certificate, DigestAlgorithm};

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
            signature_time_stamp: self.signature_time_stamps().first().cloned(),
        }
    }

    /// What is wrong with its signature over `object`, whose bytes are `None` if nobody gave them.
    pub(crate) fn check(&self, object: &SignedObject, bytes: Option<&[u8]>) -> Vec<FindingKind> {
        check_format(self, object)
            .chain(check_digest(self, object, bytes))
            .chain(check_identification(self))
            .chain(check_value(self, bytes))
            .collect()
    }
}

/// The report of a signer of `object`, whose bytes are `None` if nobody gave them.
fn report(
    signer: &Signer,
    object: &SignedObject,
    bytes: Option<&[u8]>,
    context: &Context<'_>,
) -> SignatureReport {
    let mut kinds = signer.check(object, bytes);
    kinds.push(FindingKind::NoCertificateChainFound);
    let summary = signer.summary();
    let mut findings: Vec<_> = kinds.into_iter().map(|k| context.finding(k)).collect();
    findings.extend(acceptance(&summary, context));
    SignatureReport {
        summary,
        findings,
        content_time_stamps: time_stamps(&signer.content_time_stamps, object, bytes, context),
        signature_time_stamps: time_stamps(
            &signer.signature_time_stamps,
            &SignedObject::SignatureValue,
            Some(signer.signature_value()),
            context,
        ),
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

/// The reports of `time_stamps`, which should be over `object`.
fn time_stamps(
    time_stamps: &TimeStamps,
    object: &SignedObject,
    bytes: Option<&[u8]>,
    context: &Context<'_>,
) -> Vec<TimeStampReport> {
    let tokens = time_stamps.tokens.iter();
    let others = time_stamps.others.iter();
    tokens
        .map(|token| judge_token(token, object, bytes, context))
        .chain(others.map(|value| judge_other(value, context)))
        .collect()
}

/// What RFC 5652 asks of signed attributes; a countersignature has no `content-type`.
fn check_format(signer: &Signer, object: &SignedObject) -> impl Iterator<Item = FindingKind> {
    let has_attributes = signer.signed_attributes_der.is_some();
    let digest = (has_attributes && signer.message_digest().is_none())
        .then_some(FormatFault::MissingMessageDigest);
    let content_type = (has_attributes
        && *object != SignedObject::CountersignedValue
        && signer.signed_attribute(ID_CONTENT_TYPE).is_none())
    .then_some(FormatFault::MissingContentType);
    [digest, content_type]
        .into_iter()
        .flatten()
        .map(|fault| FindingKind::FormatFailure { fault })
}

/// The certificate the signer names against the one its signed attributes reference.
fn check_identification(signer: &Signer) -> impl Iterator<Item = FindingKind> {
    let references = signer
        .signed_attributes()
        .iter()
        .filter(|a| [ID_SIGNING_CERTIFICATE, ID_SIGNING_CERTIFICATE_V2].contains(&a.oid()))
        .count();
    let several = (references > 1).then_some(FindingKind::SeveralSigningCertificateReferences);
    let reference = signer
        .signing_certificate()
        .and_then(SigningCertificate::first);
    let identified = match (signer.certificate(), reference) {
        (None, _) => Some(FindingKind::NoSigningCertificateFound),
        (Some(_), None) => None,
        (Some(certificate), Some(id)) => check_reference(certificate, id),
    };
    let unbound = reference
        .is_none()
        .then_some(FindingKind::NoSigningCertificateReference);
    unbound.into_iter().chain(several).chain(identified)
}

fn check_reference(certificate: &Certificate, id: &CertId) -> Option<FindingKind> {
    match id.binds(certificate.inner()) {
        None => Some(FindingKind::UnsupportedAlgorithm {
            material: Material::SigningCertificateReference,
            algorithm: id.hash_algorithm().oid().to_string(),
        }),
        Some(false) => Some(FindingKind::NoSigningCertificateFound),
        Some(true) => id
            .issuer_serial()
            .is_some_and(|named| {
                named.issuer() != certificate.issuer()
                    || named.serial_number() != certificate.serial_number()
            })
            .then_some(FindingKind::IssuerSerialMismatch),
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
    // A missing `message-digest` is a format failure, not a wrong digest.
    let message_digest = signer.message_digest()?;
    let oid = signer.digest_algorithm().oid();
    let Some(algorithm) = DigestAlgorithm::from_oid(oid) else {
        return Some(FindingKind::UnsupportedAlgorithm {
            material: Material::MessageDigest,
            algorithm: oid.to_string(),
        });
    };
    let same = message_digest == algorithm.digest(bytes);
    (!same).then(|| FindingKind::HashFailure {
        object: object.clone(),
    })
}

fn check_value(signer: &Signer, bytes: Option<&[u8]>) -> Option<FindingKind> {
    let certificate = signer.certificate()?;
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
