//! The report of a time stamp: its token judged as a basic signature (EN 319 102-1, section 5.4).

use std::time::Duration;

use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{ExtendedKeyUsage, SubjectAltName};

use super::acceptance::out_of_bounds;
use super::chronology::Claim;
use super::verdict::Circumstances;
use super::{
    CertificateChain, Constraints, Context, Digested, Finding, FindingKind, FormatFault, Gaps,
    HashFunction, Indication, InputContext, JudgedAt, Material, Missing, SignedObject, Verdict,
    judge_digest,
};
use crate::ber::Element;
use crate::cades::{self, DecodedSignature, Signer, TimeStamps};
use crate::time_stamp::TimeStampToken;
use crate::{Certificate, ObjectIdentifier};

const ID_KP_TIME_STAMPING: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.8");

/// What was read of a time stamp, its own findings, which are not those of its signature, and its
/// verdict.
///
/// Its time is only what someone claims unless the verdict is
/// [`TotalPassed`](super::Indication::TotalPassed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimeStampReport {
    gen_time: Option<Duration>,
    tsa_certificate: Option<Certificate>,
    tsa_name: Option<String>,
    accuracy: Duration,
    ordering: bool,
    findings: Vec<Finding>,
    verdict: Verdict,
    judged_at: Duration,
    constraints: Constraints,
    chain: Option<CertificateChain>,
    gaps: Gaps,
}

impl TimeStampReport {
    /// The report of `token`, or of what is not one, signed with `certificate`.
    fn new(
        token: Option<&TimeStampToken>,
        certificate: Option<&Certificate>,
        mut findings: Vec<Finding>,
        context: &InputContext<'_>,
    ) -> Self {
        let chain = context.tsa_chain(certificate);
        findings.extend(chain.kinds.into_iter().map(|kind| context.finding(kind)));
        let judged_at = context.now();
        let constraints = context.constraints;
        Self {
            gen_time: token.map(TimeStampToken::time),
            tsa_certificate: certificate.cloned(),
            tsa_name: token.and_then(TimeStampToken::tsa_name),
            accuracy: token.map_or(Duration::ZERO, TimeStampToken::accuracy),
            ordering: token.is_some_and(TimeStampToken::ordering),
            verdict: Verdict::derive(
                &findings,
                &circumstances(certificate, chain.chain.as_ref(), judged_at, constraints),
            ),
            findings,
            judged_at,
            constraints,
            chain: chain.chain,
            gaps: chain.gaps,
        }
    }

    pub(super) fn add_missing(&self, missing: &mut Missing) {
        missing.add(&self.verdict, &self.gaps);
    }

    /// Changes the findings, and the verdict with them.
    pub(crate) fn amend(&mut self, change: impl FnOnce(&mut Vec<Finding>)) {
        change(&mut self.findings);
        let certificate = self.tsa_certificate.as_ref();
        let chain = self.chain.as_ref();
        let circumstances = circumstances(certificate, chain, self.judged_at, self.constraints);
        self.verdict = Verdict::derive(&self.findings, &circumstances);
    }

    /// When the TSA claims to have stamped, since the Unix epoch; `None` if it is not a time-stamp
    /// token.
    #[must_use]
    pub fn gen_time(&self) -> Option<Duration> {
        self.gen_time
    }

    /// The certificate the time stamp identifies as the TSA's, `None` if neither it nor the
    /// material has it.
    #[must_use]
    pub fn tsa_certificate(&self) -> Option<&Certificate> {
        self.tsa_certificate.as_ref()
    }

    /// The directory name the TSA gives itself, as an RFC 4514 string.
    #[must_use]
    pub fn tsa_name(&self) -> Option<&str> {
        self.tsa_name.as_deref()
    }

    /// The findings about this time stamp alone.
    #[must_use]
    pub fn findings(&self) -> &[Finding] {
        &self.findings
    }

    /// The verdict on this time stamp, which its signature does not share. Only one that is
    /// [`TotalPassed`](super::Indication::TotalPassed) proves its time.
    #[must_use]
    pub fn verdict(&self) -> &Verdict {
        &self.verdict
    }

    pub(crate) fn passed(&self) -> bool {
        self.verdict.indication() == Indication::TotalPassed
    }

    /// The chain of the certificate of the TSA, `None` if no one reaches a trust anchor. What is wrong
    /// with its certificates is in [`findings`](Self::findings).
    #[must_use]
    pub fn chain(&self) -> Option<&CertificateChain> {
        self.chain.as_ref()
    }

    /// The time this claims, `None` if it was not checked to hold over what it should.
    pub(super) fn claim(&self) -> Option<Claim<'_>> {
        let unproven = self.findings.iter().any(|finding| unproves(finding.kind()));
        Some(Claim {
            time: self.gen_time.filter(|_| !unproven)?,
            accuracy: self.accuracy,
            ordering: self.ordering,
            tsa: self.tsa_certificate.as_ref(),
        })
    }
}

/// A time stamp is judged as a signature with no time stamps of its own.
fn circumstances<'a>(
    certificate: Option<&'a Certificate>,
    chain: Option<&'a CertificateChain>,
    judged_at: Duration,
    constraints: Constraints,
) -> Circumstances<'a> {
    Circumstances {
        certificate,
        chain,
        best_signature_time: judged_at,
        content_time_stamps: &[],
        signature_time_stamps: &[],
        document_time_stamps: &[],
        constraints,
    }
}

/// Whether a time stamp with this finding was not shown to hold over what it should.
fn unproves(kind: &FindingKind) -> bool {
    match kind {
        FindingKind::FormatFailure { .. }
        | FindingKind::NoSigningCertificateFound
        | FindingKind::SignedDataNotFound { .. }
        | FindingKind::HashFailure { .. }
        | FindingKind::SigCryptoFailure
        | FindingKind::WorkLimitReached { .. } => true,
        FindingKind::UnsupportedAlgorithm { material, .. } => match material {
            Material::TimeStampImprint
            | Material::SignatureValue
            | Material::MessageDigest
            | Material::Transform => true,
            Material::SigningCertificateReference
            | Material::SigningCertificateSignature
            | Material::CaCertificateSignature { .. }
            | Material::RevocationDataSignature { .. } => false,
        },
        FindingKind::NoCertificateChainFound
        | FindingKind::ChainWorkLimitReached
        | FindingKind::PathFault { .. }
        | FindingKind::RevocationDataMissing { .. }
        | FindingKind::RevocationDataRejected { .. }
        | FindingKind::RevocationDataNotFresh { .. }
        | FindingKind::RevocationIssuerOutsideValidity { .. }
        | FindingKind::CertificateRevoked { .. }
        | FindingKind::CertificateOnHold { .. }
        | FindingKind::IssuerSerialMismatch
        | FindingKind::KeyIdentifierMismatch
        | FindingKind::NoSigningCertificateReference
        | FindingKind::SeveralSigningCertificateReferences
        | FindingKind::ManifestMemberNotGiven { .. }
        | FindingKind::NoClaimedSigningTime
        | FindingKind::ClaimedSigningTimeOutsideCertificate
        | FindingKind::OutsideCertificateValidity
        | FindingKind::NotTimeStampingCertificate
        | FindingKind::TsaNameMismatch
        | FindingKind::TimestampOrderFailure { .. }
        | FindingKind::ExpiredBeforeContentTimeStamp
        | FindingKind::RevokedBeforeContentTimeStamp { .. }
        | FindingKind::NotYetValidAtSignatureTimeStamp
        | FindingKind::WeakKey
        | FindingKind::WeakAlgorithm { .. }
        | FindingKind::ChangeNotAllowed { .. }
        | FindingKind::RevisionNotAnalysed { .. }
        | FindingKind::LockUnreadable { .. } => false,
    }
}

/// The reports of `time_stamps`, which should be over `object`.
pub(crate) fn judge_time_stamps(
    time_stamps: &TimeStamps,
    object: &SignedObject,
    octets: Option<&Digested<'_>>,
    context: &InputContext<'_>,
) -> Vec<TimeStampReport> {
    let tokens = time_stamps.tokens.iter();
    let others = time_stamps.others.iter();
    tokens
        .map(|token| judge_token(token, object, octets, context))
        .chain(others.map(|value| judge_other(value, context)))
        .collect()
}

/// The report of `token`, which should be over `object`, whose octets are `None` if nobody gave
/// them.
pub(crate) fn judge_token(
    token: &TimeStampToken,
    object: &SignedObject,
    octets: Option<&Digested<'_>>,
    context: &InputContext<'_>,
) -> TimeStampReport {
    judge_token_by(token, object, context, |hash| match octets {
        Some(octets) => Ok(hash.map(|hash| octets.digest(hash).to_vec())),
        None => Err(FindingKind::SignedDataNotFound {
            object: object.clone(),
        }),
    })
}

/// The report of `token`, which should be over `object`. `digest` gives its digest, nothing for a
/// hash rades does not compute, or why it cannot be known.
pub(crate) fn judge_token_by(
    token: &TimeStampToken,
    object: &SignedObject,
    context: &InputContext<'_>,
    digest: impl FnOnce(Option<HashFunction>) -> Result<Option<Vec<u8>>, FindingKind>,
) -> TimeStampReport {
    let mut findings: Vec<_> = check_imprint(token, object, context, digest).collect();
    let info = Some(token.info());
    let certificate = token.signer().certificate_in(context);
    findings.extend(check_signer(token.signer(), certificate, info, context));
    let misnamed = certificate
        .zip(token.tsa())
        .is_some_and(|(certificate, name)| !name.is_ok_and(|name| names(&name, certificate)));
    findings.extend(misnamed.then(|| context.finding(FindingKind::TsaNameMismatch)));
    TimeStampReport::new(Some(token), certificate, findings, context)
}

/// The CMS in the value of a time-stamp attribute that is not a time-stamp token, whatever follows it.
fn decode_other(value: &[u8]) -> Option<DecodedSignature> {
    let value = Element::first(value).map_or(value, |element| element.raw());
    let (decoded, _) = cades::decode_without_time_stamps(value).ok()?;
    Some(decoded)
}

/// The certificates in the value of a time-stamp attribute that is not a time-stamp token.
pub(crate) fn certificates_of_other(value: &[u8]) -> Vec<Certificate> {
    let decoded = decode_other(value);
    decoded.map_or_else(Vec::new, |decoded| decoded.certificates().to_vec())
}

/// The report of the value of a time-stamp attribute that is not a time-stamp token, whose
/// signature is still checked if it has one signer, whatever follows it.
pub(crate) fn judge_other(value: &[u8], context: &InputContext<'_>) -> TimeStampReport {
    let fault = FormatFault::NotTimeStampToken;
    let mut findings = vec![context.finding(FindingKind::FormatFailure { fault })];
    let decoded = decode_other(value);
    let certificate = decoded.as_ref().and_then(|decoded| {
        let [signer] = decoded.signers() else {
            return None;
        };
        let certificate = signer.certificate_in(context);
        let info = decoded.content();
        findings.extend(check_signer(signer, certificate, info, context));
        certificate
    });
    TimeStampReport::new(None, certificate, findings, context)
}

/// The digest `token` is over against that of `object`, its algorithm judged at the `genTime`
/// (TS 119 312, section 9.2).
fn check_imprint(
    token: &TimeStampToken,
    object: &SignedObject,
    context: &Context<'_>,
    digest: impl FnOnce(Option<HashFunction>) -> Result<Option<Vec<u8>>, FindingKind>,
) -> impl Iterator<Item = Finding> {
    let imprint = token.imprint();
    let digest = match digest(HashFunction::from_oid(imprint.algorithm())) {
        Err(kind) => Some(kind),
        Ok(Some(digest)) if digest != imprint.digest() => Some(FindingKind::HashFailure {
            object: object.clone(),
        }),
        Ok(_) => None,
    };
    let time = token.time();
    let terms = context.terms_at(time);
    let algorithm = judge_digest(imprint.algorithm(), Material::TimeStampImprint, terms)
        .map(|kind| Finding::new(kind, JudgedAt::TimeStamp(time)));
    digest
        .map(|kind| context.finding(kind))
        .into_iter()
        .chain(algorithm)
}

/// The signature of the TSA over `info`, and its certificate.
fn check_signer(
    tsa: &Signer,
    certificate: Option<&Certificate>,
    info: Option<&[u8]>,
    context: &Context<'_>,
) -> Vec<Finding> {
    let info = info.map(Digested::new);
    let object = SignedObject::TimeStampInfo;
    let mut kinds = tsa.check(certificate, &object, info.as_ref(), context.terms());
    if certificate.is_some_and(|certificate| !is_for_time_stamping(certificate)) {
        kinds.push(FindingKind::NotTimeStampingCertificate);
    }
    let findings = kinds.into_iter().map(|kind| context.finding(kind));
    findings
        .chain(certificate.and_then(|certificate| out_of_bounds(certificate, context)))
        .collect()
}

fn is_for_time_stamping(certificate: &Certificate) -> bool {
    let tbs = certificate.inner().tbs_certificate();
    let usage = tbs.get_extension::<ExtendedKeyUsage>();
    matches!(usage, Ok(Some((true, usage))) if usage.0 == [ID_KP_TIME_STAMPING])
}

/// Whether `name` is the subject of `certificate` or one of its alternative names.
fn names(name: &GeneralName, certificate: &Certificate) -> bool {
    let tbs = certificate.inner().tbs_certificate();
    let same = |other: &GeneralName| match (name, other) {
        // As strings, since the TSA may encode them in another string type.
        (GeneralName::DirectoryName(name), GeneralName::DirectoryName(other)) => {
            name.to_string() == other.to_string()
        }
        _ => name == other,
    };
    let alternative = tbs.get_extension::<SubjectAltName>().ok().flatten();
    same(&GeneralName::DirectoryName(tbs.subject().clone()))
        || alternative.is_some_and(|(_, names)| names.0.iter().any(same))
}
