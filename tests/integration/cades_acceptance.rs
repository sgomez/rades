//! The claimed signing time and the validity of the signing certificate, as `validate` judges them.

use crate::common;

use std::time::Duration;

use common::cms::{children, resigned, signer_infos};
use rades::cades::{self, Certificates, Content, Options};
use rades::validation::{Context, FindingKind, JudgedAt, SignatureReport, SubIndication};
use rades::{Certificate, DigestAlgorithm, SignatureAlgorithm, SigningTime};

const RSA_SHA256: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);
/// 2026-10-21T12:00:00Z, within the validity of `signer-rsa`.
const NOW: Duration = Duration::from_secs(1_792_584_000);
/// 2020-06-01T00:00:00Z, within the validity of `signer-expired` and before that of `signer-rsa`.
const IN_2020: Duration = Duration::from_secs(1_590_969_600);
/// 2090-06-01T00:00:00Z, within the validity of `signer-not-yet-valid`.
const IN_2090: Duration = Duration::from_secs(3_800_044_800);
const SECOND: Duration = Duration::from_secs(1);
const ID_SIGNING_TIME: &[u8] = b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x09\x05";

/// An attached signature of `signer` claiming to sign at `time`.
fn sign(signer: &str, time: Duration) -> Vec<u8> {
    let options = Options::default().certificates(Certificates::Chain(vec![common::certificate(
        "intermediate",
    )]));
    let pending = cades::sign(
        Content::Attached(b"hello"),
        &common::certificate(signer),
        RSA_SHA256,
        SigningTime::from_unix_seconds(time.as_secs()).unwrap(),
        &options,
    )
    .unwrap();
    let value = common::sign_rsa_pkcs1(signer, &pending.data_to_sign()[0]);
    pending.complete(&[value]).unwrap()
}

/// A signature of `signer-rsa` that claims no signing time.
fn without_signing_time() -> Vec<u8> {
    resigned(&sign("signer-rsa", NOW), |attributes| {
        attributes.retain(|attribute| children(attribute)[0] != ID_SIGNING_TIME);
    })
}

fn report(signature: &[u8], now: Duration) -> SignatureReport {
    assert_eq!(signer_infos(signature).len(), 1);
    let decoded = cades::decode(signature).unwrap();
    decoded.validate(&Context::new(now)).signatures()[0].clone()
}

/// The findings but the missing chain, with the time each is judged at.
fn findings(signature: &[u8], now: Duration) -> Vec<(FindingKind, JudgedAt)> {
    report(signature, now)
        .findings()
        .iter()
        .filter(|f| *f.kind() != FindingKind::NoCertificateChainFound)
        .map(|f| (f.kind().clone(), f.judged_at()))
        .collect()
}

fn claimed_outside(time: Duration) -> (FindingKind, JudgedAt) {
    (
        FindingKind::ClaimedSigningTimeOutsideCertificate,
        JudgedAt::ClaimedSigningTime(time),
    )
}

fn out_of_bounds(now: Duration) -> (FindingKind, JudgedAt) {
    (FindingKind::OutOfBoundsNoPoe, JudgedAt::Now(now))
}

fn validity(signer: &str) -> (Duration, Duration) {
    let certificate: Certificate = common::certificate(signer);
    (certificate.not_before(), certificate.not_after())
}

#[test]
fn a_summary_gives_the_claimed_signing_time() {
    let claimed = |signature: &[u8]| {
        let decoded = cades::decode(signature).unwrap();
        decoded.signers()[0].summary().claimed_signing_time()
    };
    assert_eq!(claimed(&sign("signer-rsa", NOW)), Some(NOW));
    assert_eq!(claimed(&without_signing_time()), None);
}

#[test]
fn a_signature_that_claims_no_time_says_so() {
    let signature = without_signing_time();
    assert_eq!(
        findings(&signature, NOW),
        [(FindingKind::NoClaimedSigningTime, JudgedAt::Now(NOW))]
    );
    assert_eq!(
        FindingKind::NoClaimedSigningTime.sub_indication(),
        Some(SubIndication::SigConstraintsFailure)
    );
    common::assert_golden("cades/bb-attached-rsa-sha256-no-signing-time.p7m", &signature);
}

#[test]
fn a_claimed_time_outside_the_certificate_is_judged_at_that_time() {
    let signature = sign("signer-rsa", IN_2020);
    assert_eq!(findings(&signature, NOW), [claimed_outside(IN_2020)]);
    assert_eq!(
        FindingKind::ClaimedSigningTimeOutsideCertificate.sub_indication(),
        Some(SubIndication::SigConstraintsFailure)
    );
    common::assert_golden(
        "cades/bb-attached-rsa-sha256-claimed-before-certificate.p7m",
        &signature,
    );
}

#[test]
fn both_ends_of_the_validity_are_within_it() {
    let (not_before, not_after) = validity("signer-expired");
    for time in [not_before, not_after] {
        assert_eq!(findings(&sign("signer-expired", time), time), []);
    }
    let before = not_before.checked_sub(SECOND).unwrap();
    for time in [before, not_after + SECOND] {
        let claimed = sign("signer-expired", time);
        assert_eq!(findings(&claimed, not_after), [claimed_outside(time)]);
        let signature = sign("signer-expired", not_after);
        assert_eq!(findings(&signature, time), [out_of_bounds(time)]);
    }
}

#[test]
fn an_expired_certificate_is_out_of_bounds_now() {
    let signature = sign("signer-expired", IN_2020);
    assert_eq!(findings(&signature, NOW), [out_of_bounds(NOW)]);
    assert_eq!(
        FindingKind::OutOfBoundsNoPoe.sub_indication(),
        Some(SubIndication::OutOfBoundsNoPoe)
    );
    assert_eq!(
        SubIndication::OutOfBoundsNoPoe.to_string(),
        "OUT_OF_BOUNDS_NO_POE"
    );
    common::assert_golden("cades/bb-attached-rsa-sha256-expired.p7m", &signature);
}

#[test]
fn a_certificate_not_yet_valid_is_out_of_bounds_now() {
    let signature = sign("signer-not-yet-valid", IN_2090);
    assert_eq!(findings(&signature, NOW), [out_of_bounds(NOW)]);
    common::assert_golden("cades/bb-attached-rsa-sha256-not-yet-valid.p7m", &signature);
}
