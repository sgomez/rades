//! The findings of a signature on the order of its time stamps and its certificate's validity.

use std::time::Duration;

use rades::validation::{Context, FindingKind, JudgedAt, Material};

use super::signed::{BOTH, C14N, HELLO, WORLD, signed_by, transformed_by};
use super::{
    DECEMBER, all, assert_vector, at, encapsulated, report, signed, sound, stamp_kinds, stamped,
};
use crate::xades_validate::NOW;
/// The findings of the signature that are judged at a `genTime`.
fn at_gen_time(xml: &str) -> Vec<(FindingKind, JudgedAt)> {
    let report = report(xml, &Context::new(NOW));
    let findings = report.findings().iter();
    findings
        .filter(|f| matches!(f.judged_at(), JudgedAt::TimeStamp(_)))
        .map(|f| (f.kind().clone(), f.judged_at()))
        .collect()
}

fn judged(kind: FindingKind, seconds: u64) -> [(FindingKind, JudgedAt); 1] {
    [(kind, JudgedAt::TimeStamp(Duration::from_secs(seconds)))]
}

#[test]
fn a_content_time_stamp_after_a_signature_one_is_out_of_order() {
    let later = all(&encapsulated(&at(&[HELLO, WORLD].concat(), DECEMBER + 60)));
    let xml = stamped(&signed(&BOTH, &later), sound);
    let order = FindingKind::TimestampOrderFailure {
        signature_gen_time: Duration::from_secs(DECEMBER),
    };
    assert_eq!(at_gen_time(&xml), judged(order, DECEMBER + 60));
    assert_vector("order", &xml);
}

#[test]
fn a_content_time_stamp_after_the_certificate_expired_is_reported() {
    let stamp = all(&encapsulated(&sound(&[HELLO, WORLD].concat())));
    let xml = signed_by("signer-expired", "2020-06-01T00:00:00Z", &BOTH, &stamp);
    let expired = FindingKind::ExpiredBeforeContentTimeStamp;
    assert_eq!(at_gen_time(&xml), judged(expired, DECEMBER));
    assert_vector("content-expired", &xml);
}

#[test]
fn a_content_time_stamp_over_a_transform_that_is_not_run_says_nothing_of_the_signature() {
    // Each leaves the octets as they are, so a validator that runs it finds the imprint correct.
    let xslt = "http://www.w3.org/TR/1999/REC-xslt-19991116";
    let xpath = "http://www.w3.org/TR/1999/REC-xpath-19991116";
    let imprint = [HELLO, WORLD].concat();
    let stamp = all(&encapsulated(&at(&imprint, DECEMBER + 60)));
    let claimed = "2020-06-01T00:00:00Z";
    let with = |algorithm: &str, inside: &str| {
        let transform = format!("<ds:Transform Algorithm=\"{algorithm}\">{inside}</ds:Transform>");
        transformed_by("signer-expired", claimed, &BOTH, &stamp, &transform)
    };

    let evaluated = stamped(&with(C14N, ""), sound);
    let order = FindingKind::TimestampOrderFailure {
        signature_gen_time: Duration::from_secs(DECEMBER),
    };
    let expired = FindingKind::ExpiredBeforeContentTimeStamp;
    let judged = [judged(order, DECEMBER + 60), judged(expired, DECEMBER + 60)].concat();
    assert_eq!(at_gen_time(&evaluated), judged);

    for (algorithm, inside) in [(xslt, ""), (xpath, "<ds:XPath>true()</ds:XPath>")] {
        let xml = with(algorithm, inside);
        for xml in [&xml, &stamped(&xml, sound)] {
            assert_eq!(at_gen_time(xml), [], "{algorithm}");
            let report = report(xml, &Context::new(NOW));
            let unsupported = FindingKind::UnsupportedAlgorithm {
                material: Material::Transform,
                algorithm: algorithm.to_owned(),
            };
            assert_eq!(stamp_kinds(&report.content_time_stamps()[0]), [unsupported]);
        }
    }
    let inside = "<ds:XPath>true()</ds:XPath>";
    assert_vector("content-unsupported-transform", &with(xpath, inside));
}

#[test]
fn a_signature_time_stamp_before_the_certificate_was_valid_is_reported() {
    let xml = signed_by("signer-not-yet-valid", "2026-10-21T12:00:00Z", &BOTH, "");
    let xml = stamped(&xml, sound);
    let not_yet = FindingKind::NotYetValidAtSignatureTimeStamp;
    assert_eq!(at_gen_time(&xml), judged(not_yet, DECEMBER));
    assert_vector("signature-not-yet-valid", &xml);
}
