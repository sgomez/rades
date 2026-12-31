//! The maximum age that the caller sets for the revocation data of signers and TSAs.

use crate::chain::{report, sign, stamped};
use crate::common;
use crate::ocsp_status::kinds;

use std::time::Duration;

use common::crl::CrlBuilder;
use common::ocsp::{OcspBuilder, responder};
use rades::ocsp::OcspResponse;
use rades::validation::{Constraints, Context, FindingKind, SignatureReport, ValidationMaterial, Verdict};
use rades::{Certificate, Crl};

/// 2026-12-31T00:00:00Z.
const NOW: Duration = Duration::from_secs(1_798_675_200);
/// 2026-12-20T00:00:00Z, five days after every CRL and response is issued.
const DECEMBER_20: Duration = Duration::from_secs(1_797_724_800);
const THEN: &str = "20261220000000Z";
const DAY: Duration = Duration::from_secs(86_400);
const SECOND: Duration = Duration::from_secs(1);
const PASSED: &str = "TOTAL-PASSED";
const TRY_LATER: &str = "INDETERMINATE/TRY_LATER";
/// How old they are at [`NOW`].
const AGE: Duration = Duration::from_secs(16 * 86_400);

fn material(crls: &[Crl], responses: &[OcspResponse]) -> ValidationMaterial {
    let mut material = ValidationMaterial::new();
    material.add_certificate(common::certificate("intermediate"));
    for crl in crls {
        material.add_crl(crl.clone());
    }
    for response in responses {
        material.add_ocsp_response(response.clone());
    }
    material
}

fn judged(signature: &[u8], material: &ValidationMaterial, age: Duration, at: Option<Duration>) -> SignatureReport {
    let anchors = [common::certificate("root")];
    let constraints = Constraints::new().with_maximum_age(age);
    let context = Context::new(NOW).trust_anchors(&anchors).material(material).constraints(constraints);
    report(signature, &at.map_or(context, |at| context.existed_at(at)))
}

fn signature() -> Vec<u8> {
    sign(&common::certificate("signer-rsa"), Vec::new())
}

fn assert_verdict(verdict: &Verdict, indication: &str, causes: &[FindingKind], waived: &[FindingKind]) {
    assert_eq!(verdict.indication().to_string(), indication);
    assert_eq!(kinds(verdict.causes()), causes);
    assert_eq!(kinds(verdict.waived()), waived);
}

fn not_fresh(certificate: &Certificate, crl: &Crl) -> FindingKind {
    FindingKind::RevocationDataNotFresh {
        certificate: certificate.sha256(),
        data: crl.sha256(),
        next_update: crl.next_update(),
    }
}

#[test]
fn data_older_than_the_age_is_not_fresh_whatever_its_next_update() {
    let signer = common::certificate("signer-rsa");
    let crls = [CrlBuilder::of("root").sign(), CrlBuilder::of("intermediate").sign()];
    let material = material(&crls, &[]);
    let old = [not_fresh(&signer, &crls[1])];
    let found = judged(&signature(), &material, AGE, None);
    assert_verdict(found.verdict(), TRY_LATER, &old, &[]);
    let found = judged(&signature(), &material, AGE + SECOND, None);
    assert_eq!(found.findings(), []);
    assert_verdict(found.verdict(), PASSED, &[], &[]);
}

#[test]
fn data_younger_than_the_age_passes_and_is_waived_if_newer_was_due() {
    let signer = common::certificate("signer-rsa");
    for next_update in [Some(THEN), None] {
        let crl = CrlBuilder::of("intermediate").next_update(next_update).sign();
        let stale = [not_fresh(&signer, &crl)];
        let material = material(&[CrlBuilder::of("root").sign(), crl], &[]);
        let found = judged(&signature(), &material, AGE + SECOND, None);
        assert_eq!(kinds(found.findings()), stale);
        assert_verdict(found.verdict(), PASSED, &[], &stale);
        let found = judged(&signature(), &material, AGE, None);
        assert_verdict(found.verdict(), TRY_LATER, &stale, &[]);
    }
}

#[test]
fn the_age_is_that_at_the_best_signature_time() {
    let signer = common::certificate("signer-rsa");
    let crl = CrlBuilder::of("intermediate").next_update(Some("20261218000000Z")).sign();
    let stale = [not_fresh(&signer, &crl)];
    let material = material(&[CrlBuilder::of("root").sign(), crl], &[]);
    let at = |age, at| judged(&signature(), &material, age, Some(at));
    let five_days = DAY * 5;
    assert_verdict(at(five_days, DECEMBER_20).verdict(), TRY_LATER, &stale, &[]);
    assert_verdict(at(five_days + SECOND, DECEMBER_20).verdict(), PASSED, &[], &stale);
    // Fresh by its `nextUpdate` too.
    let before = DECEMBER_20.checked_sub(DAY * 3).unwrap();
    assert_verdict(at(five_days, before).verdict(), PASSED, &[], &[]);
}

#[test]
fn the_data_about_a_ca_keeps_its_next_update() {
    let ca = common::certificate("intermediate");
    let of_signer = CrlBuilder::of("intermediate").issued("20261230000001Z").sign();
    let old = CrlBuilder::of("root").sign();
    let found = judged(&signature(), &material(&[old, of_signer.clone()], &[]), DAY, None);
    assert_verdict(found.verdict(), PASSED, &[], &[]);

    let stale = CrlBuilder::of("root").next_update(Some(THEN)).sign();
    let expected = [not_fresh(&ca, &stale)];
    let found = judged(&signature(), &material(&[stale, of_signer], &[]), AGE + DAY, None);
    assert_verdict(found.verdict(), TRY_LATER, &expected, &[]);
}

#[test]
fn the_data_about_a_tsa_is_held_to_the_age_too() {
    let tsa = common::certificate("tsa");
    let crl = CrlBuilder::of("intermediate").next_update(Some(THEN)).sign();
    let stale = [not_fresh(&tsa, &crl)];
    let material = material(&[CrlBuilder::of("root").sign(), crl], &[]);
    let signature = stamped(&signature());
    let found = judged(&signature, &material, AGE + SECOND, None);
    assert_verdict(found.signature_time_stamps()[0].verdict(), PASSED, &[], &stale);
    let found = judged(&signature, &material, AGE, None);
    assert_verdict(found.signature_time_stamps()[0].verdict(), TRY_LATER, &stale, &[]);
}

#[test]
fn the_data_about_an_ocsp_responder_keeps_its_next_update() {
    let certificate = responder("signer-ecdsa", "intermediate", &[]);
    let about = common::certificate_der("signer-rsa");
    let response = OcspBuilder::by("signer-ecdsa", &certificate, "intermediate", &about);
    let response = response.embedding(&certificate).issued("20261230000001Z").sign();
    let judged = |next_update| {
        let own = OcspBuilder::of("intermediate", &certificate).next_update(next_update).sign();
        let material = material(&[CrlBuilder::of("root").sign()], &[response.clone(), own]);
        let found = judged(&signature(), &material, DAY, None);
        (found.verdict().indication().to_string(), found.verdict().waived().len())
    };
    assert_eq!(judged(Some("20270601000000Z")), (PASSED.to_owned(), 0));
    assert_eq!(judged(Some(THEN)), (TRY_LATER.to_owned(), 0));
}
