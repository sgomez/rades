//! The time stamps of a signature against each other and against its certificate, at their
//! `genTime`s (EN 319 102-1, sections 5.3.4 and 5.5.4).

use std::sync::Arc;
use std::time::Duration;

use super::verdict::later_time_stamps;
use super::{Finding, FindingKind, JudgedAt, TimeStampReport};
use crate::Certificate;

/// What the time stamps say of the signature of `certificate`, which was revoked at `revoked`; only those that hold over what they
/// should count. The verdict tells which of them are proven.
pub(crate) fn chronology(
    certificate: Option<&Certificate>,
    revoked: Option<Duration>,
    content: &[TimeStampReport],
    signature: &[TimeStampReport],
    document: &[Arc<TimeStampReport>],
) -> Vec<Finding> {
    let judged = |kind, time| Finding::new(kind, JudgedAt::TimeStamp(time));
    // Those that passed first, so that no other one hides them.
    let passed = TimeStampReport::passed;
    let later = || later_time_stamps(signature, document);
    let disorder = out_of_order(
        content.iter().filter(|stamp| passed(stamp)),
        later().filter(|stamp| passed(stamp)),
    )
    .or_else(|| out_of_order(content.iter(), later()));
    let disorder = disorder.map(|(content, signature)| {
        let kind = FindingKind::TimestampOrderFailure {
            signature_gen_time: signature.time,
        };
        judged(kind, content.time)
    });
    let mut findings: Vec<_> = disorder.into_iter().collect();
    let content = content.iter().filter_map(TimeStampReport::claim);
    let later = later().filter_map(TimeStampReport::claim);
    let Some(certificate) = certificate else {
        return findings;
    };
    findings.extend(revoked.into_iter().flat_map(|revocation_time| {
        let after = content.clone().filter(move |c| c.time > revocation_time);
        let kind = FindingKind::RevokedBeforeContentTimeStamp { revocation_time };
        after.map(move |stamp| judged(kind.clone(), stamp.time))
    }));
    findings.extend(
        content
            .filter(|stamp| stamp.time > certificate.not_after())
            .map(|stamp| judged(FindingKind::ExpiredBeforeContentTimeStamp, stamp.time)),
    );
    findings.extend(
        later
            .filter(|stamp| stamp.time < certificate.not_before())
            .map(|stamp| judged(FindingKind::NotYetValidAtSignatureTimeStamp, stamp.time)),
    );
    findings
}

/// The first content time stamp made after one that is later than the signature, and that one.
pub(super) fn out_of_order<'a>(
    content: impl Iterator<Item = &'a TimeStampReport>,
    signature: impl Iterator<Item = &'a TimeStampReport>,
) -> Option<(Claim<'a>, Claim<'a>)> {
    let signature: Vec<_> = signature.filter_map(TimeStampReport::claim).collect();
    content
        .filter_map(TimeStampReport::claim)
        .find_map(|content| {
            let earlier = signature.iter().find(|stamp| content.is_after(stamp))?;
            Some((content, *earlier))
        })
}

/// When a TSA says it stamped, and how precisely (RFC 3161, section 2.4.2).
#[derive(Clone, Copy)]
pub(super) struct Claim<'a> {
    pub(super) time: Duration,
    pub(super) accuracy: Duration,
    pub(super) ordering: bool,
    pub(super) tsa: Option<&'a Certificate>,
}

impl Claim<'_> {
    /// Whether this time is later than that of `other` beyond doubt.
    fn is_after(&self, other: &Self) -> bool {
        let same_tsa = self.tsa.is_some() && self.tsa == other.tsa;
        let margin = if same_tsa && self.ordering && other.ordering {
            Duration::ZERO
        } else {
            self.accuracy.saturating_add(other.accuracy)
        };
        self.time > other.time.saturating_add(margin)
    }
}
