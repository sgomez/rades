//! Basic validation of a decoded signature.

use std::time::Duration;

use super::decode::TimeStamps;
use super::{CertId, DecodedSignature, Signer, SigningCertificate};
use crate::cms::read::ID_SIGNING_CERTIFICATE;
use crate::cms::{ID_CONTENT_TYPE, ID_SIGNING_CERTIFICATE_V2};
use crate::validation::{
    Context, FindingKind, FormatFault, HashFunction, Material, ReadAlgorithm, Scheme,
    SignatureReport, SignatureSummary, SignedObject, TimeStampReport, ValidationReport,
    Verification, acceptance, chronology, judge_certificate, judge_digest, judge_other,
    judge_token, judge_value, signature_scheme, verify,
};
use crate::{Certificate, ObjectIdentifier};

impl DecodedSignature {
    /// Validates each signer, and its countersignatures, at the time of `context`: over the
    /// attached content or else the detached one of `context`.
    #[must_use]
    pub fn validate(&self, context: &Context<'_>) -> ValidationReport {
        self.validate_over(self.content().or(context.content()), context)
    }

    /// Validates over `signed`, whatever content the signature or `context` carry.
    pub(crate) fn validate_over(
        &self,
        signed: Option<&[u8]>,
        context: &Context<'_>,
    ) -> ValidationReport {
        ValidationReport::new(
            self.signers()
                .iter()
                .map(|signer| {
                    signer.report(signer.summary(), &SignedObject::Content, signed, context)
                })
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
            algorithm: ReadAlgorithm::new(self.scheme(), self.certificate()),
            signature_time_stamp: self.signature_time_stamps().first().cloned(),
        }
    }

    /// What is wrong at `now` with its signature over `object`, whose bytes are `None` if nobody
    /// gave them.
    pub(crate) fn check(
        &self,
        object: &SignedObject,
        bytes: Option<&[u8]>,
        now: Duration,
    ) -> Vec<FindingKind> {
        check_format(self, object)
            .chain(check_digest(self, object, bytes))
            .chain(check_identification(self))
            .chain(check_value(self, bytes))
            .chain(judge_algorithms(self, now))
            .collect()
    }

    /// Its report as a signer of `object`, whose bytes are `None` if nobody gave them.
    pub(crate) fn report(
        &self,
        summary: SignatureSummary,
        object: &SignedObject,
        bytes: Option<&[u8]>,
        context: &Context<'_>,
    ) -> SignatureReport {
        let mut kinds = self.check(object, bytes, context.now());
        kinds.push(FindingKind::NoCertificateChainFound);
        let mut findings: Vec<_> = kinds.into_iter().map(|k| context.finding(k)).collect();
        findings.extend(acceptance(&summary, context));
        let value = Some(self.signature_value());
        let countersigned = SignedObject::CountersignedValue;
        let content_time_stamps = time_stamps(&self.content_time_stamps, object, bytes, context);
        let signature_time_stamps = time_stamps(
            &self.signature_time_stamps,
            &SignedObject::SignatureValue,
            value,
            context,
        );
        findings.extend(chronology(
            summary.signing_certificate(),
            &content_time_stamps,
            &signature_time_stamps,
        ));
        SignatureReport {
            summary,
            findings,
            content_time_stamps,
            signature_time_stamps,
            countersignatures: self
                .countersignatures()
                .iter()
                .map(|signer| signer.report(signer.summary(), &countersigned, value, context))
                .collect(),
        }
    }

    fn scheme(&self) -> Result<Scheme, ObjectIdentifier> {
        let signature = self.signature_algorithm();
        let digest = self.digest_algorithm().oid();
        signature_scheme(signature.oid(), signature.parameters(), Some(digest))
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
    // Of a digest rades does not compute, `judge_algorithms` says so.
    if !id.binds(certificate.inner())? {
        return Some(FindingKind::NoSigningCertificateFound);
    }
    id.issuer_serial()
        .is_some_and(|named| {
            named.issuer() != certificate.issuer()
                || named.serial_number() != certificate.serial_number()
        })
        .then_some(FindingKind::IssuerSerialMismatch)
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
    let algorithm = HashFunction::from_oid(signer.digest_algorithm().oid())?;
    let same = message_digest == algorithm.digest(bytes);
    (!same).then(|| FindingKind::HashFailure {
        object: object.clone(),
    })
}

/// Without a scheme rades computes there is nothing to verify with: [`judge_algorithms`] says so.
fn check_value(signer: &Signer, bytes: Option<&[u8]>) -> Option<FindingKind> {
    let certificate = signer.certificate()?;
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
    let reference = signer
        .signing_certificate()
        .and_then(SigningCertificate::first);
    if let Some(id) = reference {
        let oid = id.hash_algorithm().oid();
        kinds.extend(judge_digest(
            oid,
            Material::SigningCertificateReference,
            now,
        ));
    }
    if let Some(certificate) = certificate {
        kinds.extend(judge_certificate(certificate, now));
    }
    kinds
}
