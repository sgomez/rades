//! Basic validation of a decoded signature.

use std::time::Duration;

use super::{CertId, DecodedSignature, Signer, SigningCertificate};
use crate::cms::read::ID_SIGNING_CERTIFICATE;
use crate::cms::{ID_CONTENT_TYPE, ID_SIGNING_CERTIFICATE_V2};
use crate::validation::{
    Context, Digested, FindingKind, FormatFault, HashFunction, Material, ReadAlgorithm, Scheme,
    SignatureReport, SignatureSummary, SignedObject, ValidationReport, Verification, acceptance,
    chronology, judge_certificate, judge_digest, judge_time_stamps, judge_value, signature_scheme,
    verify,
};
use crate::{Certificate, ObjectIdentifier};

impl DecodedSignature {
    /// Validates each signer, and its countersignatures, at the time of `context`: over the
    /// attached content or else the detached one of `context`.
    #[must_use]
    pub fn validate(&self, context: &Context<'_>) -> ValidationReport {
        let signed = self.content().or(context.content()).map(Digested::new);
        self.validate_over(|_| signed.as_ref(), context)
    }

    /// Validates each signer over what `signed` gives for it, whatever content the signature or
    /// `context` carry.
    pub(crate) fn validate_over<'s, 'a: 's>(
        &self,
        signed: impl Fn(&Signer) -> Option<&'s Digested<'a>>,
        context: &Context<'_>,
    ) -> ValidationReport {
        ValidationReport::new(
            self.signers()
                .iter()
                .map(|signer| {
                    let signed = signed(signer);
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

    /// Whether its `message-digest` is that of `octets`, `None` without one or of a hash function
    /// rades does not compute.
    pub(crate) fn carries_digest_of(&self, octets: &Digested<'_>) -> Option<bool> {
        let message_digest = self.message_digest()?;
        let algorithm = HashFunction::from_oid(self.digest_algorithm().oid())?;
        Some(message_digest == octets.digest(algorithm))
    }

    /// What is wrong at `now` with its signature over `object`, whose octets are `None` if nobody
    /// gave them.
    pub(crate) fn check(
        &self,
        object: &SignedObject,
        octets: Option<&Digested<'_>>,
        now: Duration,
    ) -> Vec<FindingKind> {
        check_format(self, object)
            .chain(check_digest(self, object, octets))
            .chain(check_identification(self))
            .chain(check_value(self, octets))
            .chain(judge_algorithms(self, now))
            .collect()
    }

    /// Its report as a signer of `object`, whose octets are `None` if nobody gave them.
    pub(crate) fn report(
        &self,
        summary: SignatureSummary,
        object: &SignedObject,
        octets: Option<&Digested<'_>>,
        context: &Context<'_>,
    ) -> SignatureReport {
        let mut kinds = self.check(object, octets, context.now());
        kinds.push(FindingKind::NoCertificateChainFound);
        let mut findings: Vec<_> = kinds.into_iter().map(|k| context.finding(k)).collect();
        findings.extend(acceptance(&summary, context));
        let value = Digested::new(self.signature_value());
        let value = Some(&value);
        let countersigned = SignedObject::CountersignedValue;
        let content_time_stamps =
            judge_time_stamps(&self.content_time_stamps, object, octets, context);
        let signature_time_stamps = judge_time_stamps(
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
            coverage: None,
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
    if !id.binds(certificate)? {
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
    octets: Option<&Digested<'_>>,
) -> Option<FindingKind> {
    let Some(octets) = octets else {
        return Some(FindingKind::SignedDataNotFound {
            object: object.clone(),
        });
    };
    // A missing `message-digest` is a format failure, not a wrong digest.
    let same = signer.carries_digest_of(octets)?;
    (!same).then(|| FindingKind::HashFailure {
        object: object.clone(),
    })
}

/// Without a scheme rades computes there is nothing to verify with: [`judge_algorithms`] says so.
fn check_value(signer: &Signer, octets: Option<&Digested<'_>>) -> Option<FindingKind> {
    let certificate = signer.certificate()?;
    let attributes = signer.signed_attributes_der.as_deref().map(Digested::new);
    let covered = attributes.as_ref().or(octets)?;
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
