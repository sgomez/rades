//! The time stamps of a signature against each other and against its certificate, at their
//! `genTime`s (EN 319 102-1, sections 5.3.4 and 5.5.4).

use std::time::Duration;

use super::{Finding, FindingKind, JudgedAt, TimeStampReport};
use crate::Certificate;

/// What a trusted time stamp would prove of the signature of `certificate`; only the time stamps
/// that hold over what they should count.
pub(crate) fn chronology(
    certificate: Option<&Certificate>,
    content: &[TimeStampReport],
    signature: &[TimeStampReport],
) -> Vec<Finding> {
    let content: Vec<_> = content.iter().filter_map(TimeStampReport::claim).collect();
    let signature: Vec<_> = signature
        .iter()
        .filter_map(TimeStampReport::claim)
        .collect();
    let judged = |kind, time| Finding::new(kind, JudgedAt::TimeStamp(time));

    let out_of_order = content.iter().find_map(|content| {
        let earlier = signature.iter().find(|stamp| content.is_after(stamp))?;
        let kind = FindingKind::TimestampOrderFailure {
            signature_gen_time: earlier.time,
        };
        Some(judged(kind, content.time))
    });
    let mut findings: Vec<_> = out_of_order.into_iter().collect();
    let Some(certificate) = certificate else {
        return findings;
    };
    findings.extend(
        content
            .iter()
            .filter(|stamp| stamp.time > certificate.not_after())
            .map(|stamp| judged(FindingKind::ExpiredBeforeContentTimeStamp, stamp.time)),
    );
    findings.extend(
        signature
            .iter()
            .filter(|stamp| stamp.time < certificate.not_before())
            .map(|stamp| judged(FindingKind::NotYetValidAtSignatureTimeStamp, stamp.time)),
    );
    findings
}

/// When a TSA says it stamped, and how precisely (RFC 3161, section 2.4.2).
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
