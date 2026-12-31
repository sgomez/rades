//! The verdict derived from the findings (EN 319 102-1, sections 5.3.4 and 5.5.4).

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use super::acceptance::valid_at;
use super::chronology::out_of_order;
use super::{
    CertificateChain, Constraints, Finding, FindingKind, JudgedAt, Material, SubIndication,
    TimeStampReport,
};
use crate::Certificate;

/// The main indication of EN 319 102-1, with its sub-indication; it displays as the standard names
/// them, separated by a `/`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Indication {
    /// `TOTAL-PASSED`: every check passed, for the trust anchors given.
    TotalPassed,
    /// `TOTAL-FAILED`: the signature is wrong, whatever else is known of it.
    TotalFailed(SubIndication),
    /// `INDETERMINATE`: what is known does not tell.
    Indeterminate(SubIndication),
}

impl fmt::Display for Indication {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TotalPassed => f.write_str("TOTAL-PASSED"),
            Self::TotalFailed(sub) => write!(f, "TOTAL-FAILED/{sub}"),
            Self::Indeterminate(sub) => write!(f, "INDETERMINATE/{sub}"),
        }
    }
}

/// What validation concludes of one signature, countersignature or time stamp from its findings.
///
/// That of a countersignature or a time stamp never counts in that of its signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    indication: Indication,
    causes: Vec<Finding>,
    waived: Vec<Finding>,
    /// Whether every step before that of the chain passes.
    reaches_chain: bool,
}

/// The steps of sections 5.3.4 and 5.5.4: the first that does not pass gives the indication.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Step {
    Format,
    SigningCertificate,
    Cryptographic,
    X509,
    Acceptance,
    TimeStampOrder,
}

/// The order of the sub-indications that one step can give (sections 5.2.6.4, 5.2.7.4 and 5.2.8.4);
/// the others come last. That of an expired CA whose CRL was in time goes before that of its path fault.
const WITHIN_A_STEP: [SubIndication; 15] = [
    SubIndication::HashFailure,
    SubIndication::SigCryptoFailure,
    SubIndication::SignedDataNotFound,
    SubIndication::NoCertificateChainFound,
    SubIndication::RevokedNoPoe,
    SubIndication::TryLater,
    SubIndication::RevokedCaNoPoe,
    SubIndication::RevocationOutOfBoundsNoPoe,
    SubIndication::CertificateChainGeneralFailure,
    SubIndication::ChainConstraintsFailure,
    SubIndication::CryptoConstraintsFailure,
    SubIndication::CryptoConstraintsFailureNoPoe,
    SubIndication::OutOfBoundsNotRevoked,
    SubIndication::OutOfBoundsNoPoe,
    SubIndication::SigConstraintsFailure,
];

fn order(step: Step, indication: Indication) -> (Step, bool, usize) {
    let (failed, sub) = match indication {
        Indication::TotalPassed => (false, None),
        Indication::TotalFailed(sub) => (true, Some(sub)),
        Indication::Indeterminate(sub) => (false, Some(sub)),
    };
    let place = WITHIN_A_STEP.iter().position(|other| sub == Some(*other));
    (step, !failed, place.unwrap_or(WITHIN_A_STEP.len()))
}

/// What a verdict takes into account besides the findings.
#[derive(Clone, Copy)]
pub(super) struct Circumstances<'a> {
    /// That of the signer or the TSA.
    pub(super) certificate: Option<&'a Certificate>,
    /// That of the certificate, if it has one.
    pub(super) chain: Option<&'a CertificateChain>,
    pub(super) best_signature_time: Duration,
    pub(super) content_time_stamps: &'a [TimeStampReport],
    pub(super) signature_time_stamps: &'a [TimeStampReport],
    /// The later ones of its PDF.
    pub(super) document_time_stamps: &'a [Arc<TimeStampReport>],
    pub(super) constraints: Constraints,
}

impl Verdict {
    /// The verdict of all the findings, which come from every check, whatever failed before it.
    pub(super) fn derive(findings: &[Finding], circumstances: &Circumstances<'_>) -> Self {
        let strict = Circumstances {
            constraints: Constraints::default(),
            ..*circumstances
        };
        let forgiven = findings.iter().filter(|f| circumstances.weigh(f).is_none());
        let waived = strict.against(forgiven);
        let against = circumstances.against(findings.iter());
        let first = against.first().map(|(_, indication, _)| *indication);
        let reaches_chain = against
            .first()
            .is_none_or(|(order, ..)| order.0 >= Step::X509);
        let causes = against.into_iter().map(|(.., finding)| finding.clone());
        Self {
            indication: first.unwrap_or(Indication::TotalPassed),
            causes: causes.collect(),
            waived: waived.into_iter().map(|(.., f)| f.clone()).collect(),
            reaches_chain,
        }
    }

    /// Whether other certificates or revocation data may change it.
    pub(super) fn may_change(&self) -> bool {
        let is_revoked =
            |cause: &Finding| matches!(cause.kind(), FindingKind::CertificateRevoked { .. });
        self.reaches_chain
            && !matches!(self.indication, Indication::TotalFailed(_))
            && !self.causes.iter().any(is_revoked)
    }

    /// The indication and its sub-indication.
    #[must_use]
    pub fn indication(&self) -> Indication {
        self.indication
    }

    /// The findings that keep it from [`TotalPassed`](Indication::TotalPassed), that of the
    /// indication first. The others only inform, or no longer count for a signature that existed at
    /// its [`BestSignatureTime`](super::BestSignatureTime).
    #[must_use]
    pub fn causes(&self) -> &[Finding] {
        &self.causes
    }

    /// The findings that would be causes but for a constraint that the caller relaxed. Never empty
    /// if that is what makes it [`TotalPassed`](Indication::TotalPassed).
    #[must_use]
    pub fn waived(&self) -> &[Finding] {
        &self.waived
    }
}

impl Circumstances<'_> {
    /// Those of `findings` that are not in favour, in the order of the steps.
    fn against<'f>(
        &self,
        findings: impl Iterator<Item = &'f Finding>,
    ) -> Vec<((Step, bool, usize), Indication, &'f Finding)> {
        let against = findings.filter_map(|finding| {
            let (step, indication) = self.weigh(finding)?;
            Some((order(step, indication), indication, finding))
        });
        let mut against: Vec<_> = against.collect();
        against.sort_by_key(|(order, ..)| *order);
        against
    }

    /// The step that `finding` alone would not let pass, and what that step would give; `None` if
    /// it only informs or the best-signature-time makes up for it.
    fn weigh(&self, finding: &Finding) -> Option<(Step, Indication)> {
        use Indication::{Indeterminate, TotalFailed};
        let x509 = |sub| (Step::X509, Indeterminate(sub));
        Some(match finding.kind() {
            FindingKind::FormatFailure { .. } => {
                (Step::Format, TotalFailed(SubIndication::FormatFailure))
            }
            FindingKind::NoSigningCertificateFound => (
                Step::SigningCertificate,
                Indeterminate(SubIndication::NoSigningCertificateFound),
            ),
            FindingKind::SignedDataNotFound { .. } => (
                Step::Cryptographic,
                Indeterminate(SubIndication::SignedDataNotFound),
            ),
            FindingKind::HashFailure { .. } => {
                (Step::Cryptographic, TotalFailed(SubIndication::HashFailure))
            }
            FindingKind::SigCryptoFailure => (
                Step::Cryptographic,
                TotalFailed(SubIndication::SigCryptoFailure),
            ),
            FindingKind::WorkLimitReached { .. } | FindingKind::ManifestMemberNotGiven { .. } => {
                (Step::Cryptographic, Indeterminate(SubIndication::Custom))
            }
            FindingKind::UnsupportedAlgorithm { material, .. } => {
                let step = match material {
                    Material::SigningCertificateReference => Step::SigningCertificate,
                    Material::SigningCertificateSignature
                    | Material::CaCertificateSignature { .. }
                    | Material::RevocationDataSignature { .. } => Step::X509,
                    Material::SignatureValue
                    | Material::MessageDigest
                    | Material::Transform
                    | Material::TimeStampImprint => Step::Cryptographic,
                };
                (step, Indeterminate(SubIndication::Custom))
            }
            FindingKind::NoCertificateChainFound => x509(SubIndication::NoCertificateChainFound),
            FindingKind::PathFault { .. } => x509(SubIndication::CertificateChainGeneralFailure),
            FindingKind::RevocationDataMissing { .. } => {
                let is_required = self.constraints.requires_revocation_data();
                is_required.then_some(x509(SubIndication::CertificateChainGeneralFailure))?
            }
            FindingKind::CertificateRevoked {
                certificate, time, ..
            } => (*time <= self.best_signature_time).then(|| x509(self.revoked(certificate)))?,
            FindingKind::CertificateOnHold { since, .. } => {
                (*since <= self.best_signature_time).then_some(x509(SubIndication::TryLater))?
            }
            FindingKind::RevocationDataNotFresh { certificate, .. } => {
                let at = self.best_signature_time;
                let was_fresh = self
                    .chain
                    .is_some_and(|c| c.has_fresh_data(certificate, at, &self.constraints));
                let counts = !was_fresh && self.constraints.requires_revocation_data();
                counts.then_some(x509(SubIndication::TryLater))?
            }
            FindingKind::RevocationIssuerOutsideValidity { .. } => {
                x509(SubIndication::RevocationOutOfBoundsNoPoe)
            }
            FindingKind::ChainWorkLimitReached => x509(SubIndication::Custom),
            FindingKind::NotTimeStampingCertificate => x509(SubIndication::ChainConstraintsFailure),
            FindingKind::OutsideCertificateValidity => (Step::X509, self.outside_validity()?),
            FindingKind::ExpiredBeforeContentTimeStamp
            | FindingKind::RevokedBeforeContentTimeStamp { .. }
            | FindingKind::NotYetValidAtSignatureTimeStamp => {
                (Step::X509, TotalFailed(self.at_time_stamp(finding)?))
            }
            FindingKind::WeakAlgorithm { material, .. } => {
                self.weak_algorithm(*material, finding)?
            }
            FindingKind::WeakKey => (
                Step::Acceptance,
                Indeterminate(SubIndication::CryptoConstraintsFailure),
            ),
            FindingKind::NoClaimedSigningTime
            | FindingKind::ClaimedSigningTimeOutsideCertificate
            | FindingKind::ChangeNotAllowed { .. } => (
                Step::Acceptance,
                Indeterminate(SubIndication::SigConstraintsFailure),
            ),
            FindingKind::RevisionNotAnalysed { .. } | FindingKind::LockUnreadable { .. } => {
                (Step::Acceptance, Indeterminate(SubIndication::Custom))
            }
            FindingKind::TimestampOrderFailure { .. } => {
                let content = passed(self.content_time_stamps.iter());
                out_of_order(content, passed(self.later_time_stamps()))?;
                (
                    Step::TimeStampOrder,
                    Indeterminate(SubIndication::TimestampOrderFailure),
                )
            }
            FindingKind::RevocationDataRejected { .. }
            | FindingKind::IssuerSerialMismatch
            | FindingKind::KeyIdentifierMismatch
            | FindingKind::NoSigningCertificateReference
            | FindingKind::SeveralSigningCertificateReferences
            | FindingKind::TsaNameMismatch => return None,
        })
    }

    /// What `finding`, about the certificate at a time stamp, gives if that passed.
    fn at_time_stamp(&self, finding: &Finding) -> Option<SubIndication> {
        let content = self.content_time_stamps.iter();
        let (passed, sub) = match finding.kind() {
            FindingKind::ExpiredBeforeContentTimeStamp => {
                (passed_at(content, finding), SubIndication::Expired)
            }
            FindingKind::RevokedBeforeContentTimeStamp { .. } => {
                (passed_at(content, finding), SubIndication::Revoked)
            }
            FindingKind::NotYetValidAtSignatureTimeStamp => {
                let passed = passed_at(self.later_time_stamps(), finding);
                (passed, SubIndication::NotYetValid)
            }
            _ => return None,
        };
        passed.then_some(sub)
    }

    /// The time stamps made after the signature.
    fn later_time_stamps(&self) -> impl Iterator<Item = &TimeStampReport> {
        later_time_stamps(self.signature_time_stamps, self.document_time_stamps)
    }

    fn revoked(&self, certificate: &[u8; 32]) -> SubIndication {
        let is_revoked = |own: &Certificate| own.sha256() == *certificate;
        if self.certificate.is_some_and(is_revoked) {
            SubIndication::RevokedNoPoe
        } else {
            SubIndication::RevokedCaNoPoe
        }
    }

    /// A certificate known to be revoked has that indication, which is before in the order of the step.
    fn outside_validity(&self) -> Option<Indication> {
        let certificate = self.certificate?;
        if self.best_signature_time < certificate.not_before() {
            Some(Indication::TotalFailed(SubIndication::NotYetValid))
        } else if !self.chain.is_some_and(CertificateChain::has_own_status) {
            Some(Indication::Indeterminate(SubIndication::OutOfBoundsNoPoe))
        } else {
            (!valid_at(certificate, self.best_signature_time)).then_some(Indication::Indeterminate(
                SubIndication::OutOfBoundsNotRevoked,
            ))
        }
    }

    /// Certificates and revocation data are judged at the current time, and an imprint at its
    /// `genTime`. A signature made after a content time stamp was made with an algorithm already weak
    /// then.
    fn weak_algorithm(&self, material: Material, finding: &Finding) -> Option<(Step, Indication)> {
        let is_weak = |at| self.constraints.is_weak(finding.kind(), at);
        let no_poe = Indication::Indeterminate(SubIndication::CryptoConstraintsFailureNoPoe);
        match material {
            Material::SigningCertificateSignature
            | Material::CaCertificateSignature { .. }
            | Material::RevocationDataSignature { .. } => {
                return is_weak(finding.judged_at().time()).then_some((Step::X509, no_poe));
            }
            Material::TimeStampImprint => {
                return is_weak(finding.judged_at().time()).then_some((Step::Acceptance, no_poe));
            }
            Material::SignatureValue
            | Material::MessageDigest
            | Material::Transform
            | Material::SigningCertificateReference => {}
        }
        let mut times =
            passed(self.content_time_stamps.iter()).filter_map(TimeStampReport::gen_time);
        let indication = if times.any(is_weak) {
            Indication::Indeterminate(SubIndication::CryptoConstraintsFailure)
        } else if is_weak(self.best_signature_time) {
            no_poe
        } else {
            return None;
        };
        Some((Step::Acceptance, indication))
    }
}

/// The time stamps made after a signature: those of its value, then those of its PDF.
pub(super) fn later_time_stamps<'a>(
    signature: &'a [TimeStampReport],
    document: &'a [Arc<TimeStampReport>],
) -> impl Iterator<Item = &'a TimeStampReport> {
    signature.iter().chain(document.iter().map(AsRef::as_ref))
}

pub(super) fn passed<'a>(
    time_stamps: impl Iterator<Item = &'a TimeStampReport>,
) -> impl Iterator<Item = &'a TimeStampReport> {
    time_stamps.filter(|stamp| stamp.passed())
}

/// Whether one of `time_stamps` that passed is of the time `finding` is judged at.
fn passed_at<'a>(
    time_stamps: impl Iterator<Item = &'a TimeStampReport>,
    finding: &Finding,
) -> bool {
    passed(time_stamps)
        .filter_map(TimeStampReport::gen_time)
        .any(|time| finding.judged_at() == JudgedAt::TimeStamp(time))
}
