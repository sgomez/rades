//! What the time stamps of a signer prove counts in its verdict only if they pass.

use crate::cades_validate::{NOW, oid, validate};
use crate::cades_validate_chronology::{
    CLAIMED, CONTENT_TIME_STAMP, DECEMBER, IN_2020, both, content, signed, stamp, time_stamped,
};
use crate::chain::material;
use crate::common;

use std::time::Duration;

use common::cms::attribute;
use common::crl::CrlBuilder;
use common::legacy::{Hash, Scheme, resign, sign};
use rades::validation::{Context, FindingKind, Indication, JudgedAt, SignatureReport, SubIndication, ValidationMaterial};

/// 2026-12-31T00:00:00Z.
const LAST_DAY: Duration = Duration::from_secs(1_798_675_200);
/// 2090-06-01T00:00:00Z, within the validity of `signer-not-yet-valid`.
const IN_2090: Duration = Duration::from_secs(3_800_044_800);
const PASSED: Indication = Indication::TotalPassed;

/// The reports with the TSAs trusted and without, and the same trust in the signer.
fn judged(signature: &[u8], now: Duration) -> [SignatureReport; 2] {
    judged_with(signature, now, &material([]))
}

fn judged_with(signature: &[u8], now: Duration, crls: &ValidationMaterial) -> [SignatureReport; 2] {
    let content = content();
    let anchors = [common::certificate("intermediate")];
    let both = Context::new(now).material(crls).detached_content(&content).trust_anchors(&anchors);
    let trusted = validate(signature, &both);
    let untrusted = validate(signature, &both.tsa_trust_anchors(&[]));
    assert_eq!(trusted.findings(), untrusted.findings());
    [trusted, untrusted]
}

fn indications(reports: &[SignatureReport; 2]) -> [Indication; 2] {
    [0, 1].map(|at| reports[at].verdict().indication())
}

/// Whether a finding of the kind `of` is a cause with the TSAs trusted and without.
fn is_cause(reports: &[SignatureReport; 2], of: impl Fn(&FindingKind) -> bool) -> [bool; 2] {
    let found = |report: &SignatureReport| report.findings().iter().any(|f| of(f.kind()));
    assert!(reports.iter().all(found));
    let cause = |at: usize| reports[at].verdict().causes().iter().any(|f| of(f.kind()));
    [0, 1].map(cause)
}

fn out_of_order(signature: u64) -> FindingKind {
    let signature_gen_time = Duration::from_secs(DECEMBER + signature);
    FindingKind::TimestampOrderFailure { signature_gen_time }
}

#[test]
fn time_stamps_out_of_order_count_if_both_pass() {
    let signature = both(&stamp(&content(), 60), |value| stamp(value, 0));
    let reports = judged(&signature, NOW);
    let order = Indication::Indeterminate(SubIndication::TimestampOrderFailure);
    assert_eq!(indications(&reports), [order, PASSED]);
    assert_eq!(is_cause(&reports, |kind| *kind == out_of_order(0)), [true, false]);
}

#[test]
fn a_time_stamp_that_does_not_pass_neither_makes_nor_hides_a_failure_of_the_order() {
    let content_stamp = stamp(&content(), 60).sign();
    let signed = signed("signer-rsa", CLAIMED, Some(&content_stamp));
    let earlier = |value: &[u8]| stamp(value, 0).by("tsa-no-purpose").sign();
    let with = |seconds| {
        let signature = time_stamped(&signed, &[&earlier, &|value| stamp(value, seconds).sign()]);
        let content = content();
        let anchors = [common::certificate("intermediate")];
        let crls = material([]);
        let trusting = Context::new(NOW).trust_anchors(&anchors).material(&crls);
        validate(&signature, &trusting.detached_content(&content))
    };
    let in_order = with(120);
    assert_eq!(in_order.verdict().indication(), PASSED);
    assert_eq!(in_order.findings()[0].kind(), &out_of_order(0));

    let late = with(30);
    let [cause] = late.verdict().causes() else {
        panic!("{:?}", late.verdict())
    };
    assert_eq!(cause.kind(), &out_of_order(30));
}

#[test]
fn a_certificate_expired_before_a_content_time_stamp_fails_if_it_passes() {
    let token = stamp(&content(), 0).sign();
    let reports = judged(&signed("signer-expired", IN_2020, Some(&token)), NOW);
    let expired = Indication::TotalFailed(SubIndication::Expired);
    let unproven = Indication::Indeterminate(SubIndication::OutOfBoundsNotRevoked);
    assert_eq!(indications(&reports), [expired, unproven]);
    let of = |kind: &FindingKind| *kind == FindingKind::ExpiredBeforeContentTimeStamp;
    assert_eq!(is_cause(&reports, of), [true, false]);
}

#[test]
fn a_certificate_not_yet_valid_at_a_signature_time_stamp_fails_if_it_passes() {
    let signature = signed("signer-not-yet-valid", IN_2090.as_secs(), None);
    let signature = time_stamped(&signature, &[&|value| stamp(value, 0).sign()]);
    let reports = judged(&signature, IN_2090);
    let premature = Indication::TotalFailed(SubIndication::NotYetValid);
    assert_eq!(indications(&reports), [premature, PASSED]);
}

#[test]
fn an_algorithm_already_weak_at_a_content_time_stamp_needs_no_proof_if_it_passes() {
    let (signer, scheme, hash) = ("signer-ecdsa", Scheme::Ecdsa, Hash::Sha1);
    let signature = sign(signer, scheme, hash, &content());
    let stamped = |seconds| {
        let token = stamp(&content(), seconds).sign();
        resign(&signature, signer, scheme, hash, |attributes| {
            attributes.push(attribute(&oid(CONTENT_TIME_STAMP), &token));
        })
    };
    let already = Indication::Indeterminate(SubIndication::CryptoConstraintsFailure);
    let unproven = Indication::Indeterminate(SubIndication::CryptoConstraintsFailureNoPoe);
    assert_eq!(indications(&judged(&stamped(0), NOW)), [already, unproven]);

    // 2012-07-31T12:00:00Z, the last day of SHA-1.
    let still = 1_343_736_000 - i64::try_from(DECEMBER).unwrap();
    assert_eq!(indications(&judged(&stamped(still), NOW)), [unproven, unproven]);
}

/// The reports of a signature by a certificate revoked at `DECEMBER`, or put on hold then, with a content
/// time stamp made `seconds` later.
fn revoked(reason: u8, seconds: i64) -> [SignatureReport; 2] {
    let token = stamp(&content(), seconds).sign();
    let signer = common::certificate("signer-rsa");
    let crl = CrlBuilder::of("intermediate").revoking(&signer, "20261201000000Z", Some(reason));
    let mut crls = material([]);
    crls.add_crl(crl.sign());
    judged_with(&signed("signer-rsa", CLAIMED, Some(&token)), LAST_DAY, &crls)
}

#[test]
fn a_certificate_revoked_before_a_content_time_stamp_fails_if_it_passes() {
    let failed = Indication::TotalFailed(SubIndication::Revoked);
    let unproven = Indication::Indeterminate(SubIndication::RevokedNoPoe);
    let reports = revoked(1, 1);
    assert_eq!(indications(&reports), [failed, unproven]);
    let revocation_time = Duration::from_secs(DECEMBER);
    let of = |kind: &FindingKind| {
        *kind == FindingKind::RevokedBeforeContentTimeStamp { revocation_time }
    };
    assert_eq!(is_cause(&reports, of), [true, false]);
    let found = reports[0].findings().iter().find(|found| of(found.kind()));
    let gen_time = revocation_time + Duration::from_secs(1);
    assert_eq!(found.unwrap().judged_at(), JudgedAt::TimeStamp(gen_time));

    for seconds in [0, -1] {
        assert_eq!(indications(&revoked(1, seconds)), [unproven, unproven]);
    }
}

#[test]
fn a_certificate_on_hold_before_a_content_time_stamp_may_still_be_released() {
    let on_hold = Indication::Indeterminate(SubIndication::TryLater);
    assert_eq!(indications(&revoked(6, 1)), [on_hold, on_hold]);
}
