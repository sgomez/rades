//! The claimed signing time and the validity of a certificate (EN 319 102-1).

use std::time::Duration;

use super::{BestSignatureTime, Context, Finding, FindingKind, JudgedAt, SignatureSummary};
use crate::Certificate;

/// The findings about when a signature says it was made and whether its certificate is valid now,
/// and was not still to be at the time the caller vouches for.
pub(crate) fn acceptance(
    summary: &SignatureSummary,
    best: BestSignatureTime,
    context: &Context<'_>,
) -> Vec<Finding> {
    let certificate = summary.signing_certificate();
    let claim = match summary.claimed_signing_time() {
        None => Some(context.finding(FindingKind::NoClaimedSigningTime)),
        Some(time) => certificate
            .filter(|certificate| !valid_at(certificate, time))
            .map(|_| {
                Finding::new(
                    FindingKind::ClaimedSigningTimeOutsideCertificate,
                    JudgedAt::ClaimedSigningTime(time),
                )
            }),
    };
    let now = certificate.and_then(|certificate| out_of_bounds(certificate, context));
    // Of a time stamp, `chronology` says it.
    let early = certificate.filter(|certificate| {
        let not_before = certificate.not_before();
        matches!(best, BestSignatureTime::Caller(time) if time < not_before)
            && context.now >= not_before
    });
    let early = early.map(|_| {
        let judged_at = JudgedAt::BestSignatureTime(best.time());
        Finding::new(FindingKind::OutsideCertificateValidity, judged_at)
    });
    claim.into_iter().chain(now).chain(early).collect()
}

/// The finding of the certificate of a signer or a TSA that is not valid now.
pub(crate) fn out_of_bounds(certificate: &Certificate, context: &Context<'_>) -> Option<Finding> {
    (!valid_at(certificate, context.now))
        .then(|| context.finding(FindingKind::OutsideCertificateValidity))
}

pub(super) fn valid_at(certificate: &Certificate, time: Duration) -> bool {
    (certificate.not_before()..=certificate.not_after()).contains(&time)
}
