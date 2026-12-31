//! Who may sign an OCSP response for a CA (RFC 6960, section 4.2.2.2).

use crate::chain::{report, sign};
use crate::common;
use crate::ocsp_status::{
    DECEMBER_20, GENERAL_FAILURE, JUST_BEFORE, KEY_COMPROMISE, PASSED, REVOKED, REVOKED_NO_POE, TRY_LATER,
    certificate, judged, kinds, missing, rejected, signer, verdict, verdict_at,
};

use std::time::Duration;

use common::cms::{children, tlv};
use common::crl::CrlBuilder;
use common::issue::{ISSUER, SUBJECT, UTF8, VALIDITY, extension, issue, issue_der, name, set_extensions};
use common::ocsp::{NOCHECK, OcspBuilder, answers_ocsp, nocheck, responder};
use rades::ocsp::OcspResponse;
use rades::validation::{
    Context, FindingKind, PathRule, ResponderFault, RevocationDataFault, ValidationMaterial,
};
use rades::{Crl, ObjectIdentifier};

const KEY: &str = "signer-ecdsa";
const OTHER_KEY: &str = "signer-ecdsa-p384";

/// That of the CA with `ocsp-nocheck`, which revokes nothing.
fn unchecked() -> Vec<u8> {
    responder(KEY, "intermediate", &[nocheck()])
}

fn checked() -> Vec<u8> {
    responder(KEY, "intermediate", &[])
}

/// A response of `responder` about the DER `certificate`, embedding the first.
fn answer(responder: &[u8], certificate: &[u8]) -> OcspBuilder {
    OcspBuilder::by(KEY, responder, "intermediate", certificate).embedding(responder)
}

fn assert_rejected(response: &OcspResponse, crls: &[Crl], fault: RevocationDataFault) {
    let report = judged(&signer(), &[], crls, std::slice::from_ref(response));
    let of_signer = kinds(report.findings()).into_iter().filter(|kind| match kind {
        FindingKind::RevocationDataRejected { data, .. } => *data == response.sha256(),
        _ => true,
    });
    let found = [rejected(&signer(), response, fault), missing(&signer())];
    assert_eq!(of_signer.collect::<Vec<_>>(), found);
    assert_eq!(verdict(&report), GENERAL_FAILURE);
}

fn assert_responder(responder: &[u8], fault: ResponderFault) {
    let response = answer(responder, &signer()).sign();
    assert_rejected(&response, &[], RevocationDataFault::Responder { fault });
}

#[test]
fn a_responder_that_the_ca_issued_is_accepted() {
    let response = answer(&unchecked(), &signer());
    for response in [response.clone(), response.clone().by_key()] {
        let report = judged(&signer(), &[], &[], &[response.sign()]);
        assert_eq!(kinds(report.findings()), []);
        assert_eq!(verdict(&report), PASSED);
    }
    let revoking = response.revoking(REVOKED, KEY_COMPROMISE).sign();
    assert_eq!(verdict(&judged(&signer(), &[], &[], &[revoking])), REVOKED_NO_POE);
}

#[test]
fn the_certificate_of_a_responder_may_come_from_the_material() {
    let responder = unchecked();
    let response = OcspBuilder::by(KEY, &responder, "intermediate", &signer());
    for response in [response.clone(), response.by_key()] {
        let response = response.sign();
        assert_rejected(&response, &[], RevocationDataFault::NoResponder);
        let report = judged(&signer(), &[&responder], &[], &[response]);
        assert_eq!(kinds(report.findings()), []);
    }
}

#[test]
fn a_response_that_its_responder_did_not_sign_is_rejected() {
    let responder = unchecked();
    let forged = OcspBuilder::by(OTHER_KEY, &responder, "intermediate", &signer());
    let forged = forged.embedding(&responder).sign();
    assert_rejected(&forged, &[], RevocationDataFault::Signature);
}

#[test]
fn a_responder_without_the_purpose_is_rejected() {
    let other = issue_der(KEY, "intermediate", |tbs| set_extensions(tbs, &[nocheck()]));
    assert_responder(&other, ResponderFault::Purpose);
}

#[test]
fn of_several_certificates_of_the_responder_the_first_gives_the_reason() {
    let without_purpose = issue_der(KEY, "intermediate", |tbs| set_extensions(tbs, &[nocheck()]));
    let expired = until(b"261214235959Z");
    let (purpose, validity) = (ResponderFault::Purpose, ResponderFault::Validity);
    for (first, second, fault) in [
        (&without_purpose, &expired, purpose),
        (&expired, &without_purpose, validity),
    ] {
        let response = answer(first, &signer()).embedding(second).sign();
        assert_rejected(&response, &[], RevocationDataFault::Responder { fault });
    }
}

#[test]
fn a_responder_of_another_ca_is_rejected() {
    let of_root = responder(KEY, "root", &[nocheck()]);
    assert_responder(&of_root, ResponderFault::Issuer);
    // It names the CA, whose key did not sign it.
    let impostor = issue_der(KEY, "root", |tbs| {
        let ca = common::certificate_der("intermediate");
        tbs[ISSUER].clone_from(&children(&children(&ca)[0])[SUBJECT]);
        answers_ocsp(tbs, &[nocheck()]);
    });
    assert_responder(&impostor, ResponderFault::Issuer);
}

/// A responder whose certificate is valid until `time`, a `UTCTime`.
fn until(time: &[u8]) -> Vec<u8> {
    issue_der(KEY, "intermediate", |tbs| {
        let validity = [tlv(0x17, b"261021114038Z"), tlv(0x17, time)];
        tbs[VALIDITY] = tlv(0x30, &validity.concat());
        answers_ocsp(tbs, &[nocheck()]);
    })
}

#[test]
fn a_responder_has_to_be_valid_when_it_signs() {
    assert_responder(&until(b"261214235959Z"), ResponderFault::Validity);

    let expired_since = until(b"261220000000Z");
    let response = answer(&expired_since, &signer()).sign();
    let report = judged(&signer(), &[], &[], std::slice::from_ref(&response));
    let outside = FindingKind::RevocationIssuerOutsideValidity {
        certificate: certificate(&signer()).sha256(),
        data: response.sha256(),
        issuer: certificate(&expired_since).sha256(),
    };
    assert_eq!(kinds(report.findings()), [outside]);
    assert_eq!(verdict(&report), "INDETERMINATE/REVOCATION_OUT_OF_BOUNDS_NO_POE");

    // What counts is when it signed, not when the status was known.
    let late = answer(&expired_since, &signer()).produced("20261220000001Z").sign();
    let fault = ResponderFault::Validity;
    assert_rejected(&late, &[], RevocationDataFault::Responder { fault });
}

#[test]
fn a_responder_with_a_critical_extension_is_accepted_only_if_it_is_known() {
    let critical = |id| extension(id, true, b"\x05\x00");
    let unknown = "1.2.3.4";
    let bad = responder(KEY, "intermediate", &[nocheck(), critical(unknown)]);
    let extension = ObjectIdentifier::new_unwrap(unknown);
    let rule = PathRule::CriticalExtension { extension };
    assert_responder(&bad, ResponderFault::Path { rule });

    let good = responder(KEY, "intermediate", &[critical(NOCHECK)]);
    let report = judged(&signer(), &[], &[], &[answer(&good, &signer()).sign()]);
    assert_eq!(kinds(report.findings()), []);
}

#[test]
fn a_responder_with_a_name_that_the_ca_may_not_certify_is_rejected() {
    let responder = unchecked();
    let subject = &children(&children(&responder)[0])[SUBJECT];
    let excluded = tlv(0xa1, &tlv(0x30, &tlv(0xa4, subject)));
    let constraints = extension("2.5.29.30", true, &tlv(0x30, &excluded));
    let ca = issue("intermediate", "root", |tbs| set_extensions(tbs, &[constraints]));
    let anchors = [common::certificate("root")];
    let response = answer(&responder, &signer()).sign();
    let mut material = ValidationMaterial::new();
    material.add_certificate(ca);
    material.add_crl(CrlBuilder::of("root").sign());
    material.add_ocsp_response(response.clone());
    let now = Duration::from_secs(1_798_675_200);
    let context = Context::new(now).trust_anchors(&anchors).material(&material);
    let report = report(&sign(&certificate(&signer()), Vec::new()), &context);
    let rule = PathRule::ExcludedNames;
    let fault = RevocationDataFault::Responder { fault: ResponderFault::Path { rule } };
    let found = [rejected(&signer(), &response, fault), missing(&signer())];
    assert_eq!(kinds(report.findings()), found);
}

#[test]
fn stale_data_of_a_responder_goes_on_if_fresh_at_the_best_signature_time() {
    let responder = checked();
    let response = answer(&responder, &signer()).sign();
    let own = OcspBuilder::of("intermediate", &responder).next_update(Some(REVOKED)).sign();
    let material = [responder.as_slice()];
    let verdict = |time| verdict_at(&material, &[response.clone(), own.clone()], time);
    assert_eq!(verdict(JUST_BEFORE), PASSED);
    assert_eq!(verdict(DECEMBER_20), TRY_LATER);
}

#[test]
fn a_responder_without_nocheck_needs_revocation_data_of_its_own() {
    let responder = checked();
    let response = answer(&responder, &signer()).sign();
    let fault = ResponderFault::StatusUnknown;
    assert_rejected(&response, &[], RevocationDataFault::Responder { fault });

    // Of the CA, by OCSP.
    let own = OcspBuilder::of("intermediate", &responder);
    let report = judged(&signer(), &[], &[], &[response.clone(), own.sign()]);
    assert_eq!(kinds(report.findings()), []);
    assert_eq!(verdict(&report), PASSED);

    let revoking = own.clone().revoking(REVOKED, KEY_COMPROMISE).sign();
    let report = judged(&signer(), &[], &[], &[response.clone(), revoking]);
    let fault = RevocationDataFault::Responder { fault: ResponderFault::Revoked };
    let found = [rejected(&signer(), &response, fault), missing(&signer())];
    assert_eq!(kinds(report.findings()), found);

    let stale = own.next_update(Some("20261231000000Z")).sign();
    let report = judged(&signer(), &[], &[], &[response, stale.clone()]);
    let not_fresh = FindingKind::RevocationDataNotFresh {
        certificate: certificate(&responder).sha256(),
        data: stale.sha256(),
        next_update: Some(Duration::from_secs(1_798_675_200)),
    };
    assert_eq!(kinds(report.findings()), [not_fresh]);
    assert_eq!(verdict(&report), TRY_LATER);
}

#[test]
fn a_revoked_responder_is_rejected_even_if_a_crl_says_so() {
    let responder = checked();
    let response = answer(&responder, &signer()).sign();
    // Older than the response, so that this would decide.
    let of_ca = CrlBuilder::of("intermediate").issued("20261210000000Z");
    let revoking = of_ca.revoking(&certificate(&responder), "20261201000000Z", None);
    let report = judged(&signer(), &[], &[revoking.sign()], std::slice::from_ref(&response));
    let fault = RevocationDataFault::Responder { fault: ResponderFault::Revoked };
    assert_eq!(kinds(report.findings()), [rejected(&signer(), &response, fault)]);
    assert_eq!(verdict(&report), PASSED);
}

#[test]
fn a_responder_never_proves_its_own_status() {
    let responder = checked();
    let of_signer = answer(&responder, &signer()).sign();
    let own = answer(&responder, &responder).sign();
    let report = judged(&signer(), &[], &[], &[own, of_signer.clone()]);
    let fault = RevocationDataFault::Responder { fault: ResponderFault::StatusUnknown };
    let found = [rejected(&signer(), &of_signer, fault), missing(&signer())];
    assert_eq!(kinds(report.findings()), found);
    assert_eq!(verdict(&report), GENERAL_FAILURE);

    // Nor does the signer, though the CA allows it to answer.
    let signer = common::ocsp::responder("signer-rsa", "intermediate", &[nocheck()]);
    let own = OcspBuilder::by("signer-rsa", &signer, "intermediate", &signer);
    let own = own.embedding(&signer).sign();
    let report = judged(&signer, &[], &[], std::slice::from_ref(&own));
    let fault = RevocationDataFault::Responder { fault: ResponderFault::OwnStatus };
    assert_eq!(kinds(report.findings()), [rejected(&signer, &own, fault), missing(&signer)]);
    assert_eq!(verdict(&report), GENERAL_FAILURE);
}

#[test]
fn two_responders_that_prove_each_other_prove_nothing() {
    let named = |key, common_name| {
        issue_der(key, "intermediate", |tbs| {
            tbs[SUBJECT] = name(UTF8, "rades test", common_name);
            answers_ocsp(tbs, &[]);
        })
    };
    let (one, two) = (named(KEY, "one"), named(OTHER_KEY, "two"));
    let by = |key, signer: &[u8], certificate: &[u8]| {
        let response = OcspBuilder::by(key, signer, "intermediate", certificate);
        response.embedding(signer).sign()
    };
    let of_signer = by(KEY, &one, &signer());
    let circle = [of_signer.clone(), by(KEY, &one, &two), by(OTHER_KEY, &two, &one)];
    let report = judged(&signer(), &[], &[], &circle);
    let fault = RevocationDataFault::Responder { fault: ResponderFault::StatusUnknown };
    let found = [rejected(&signer(), &of_signer, fault), missing(&signer())];
    assert_eq!(kinds(report.findings()), found);

    // With proof from outside of one, both are proved, and in any order.
    let of_two = by(OTHER_KEY, &two, &signer());
    let outside = OcspBuilder::of("intermediate", &one).sign();
    let mut given = [circle.to_vec(), vec![of_two, outside]].concat();
    for _ in 0..given.len() {
        given.rotate_left(1);
        let report = judged(&signer(), &[], &[], &given);
        let of_signer = certificate(&signer()).sha256();
        let is_about_signer = |kind: &FindingKind| matches!(kind, FindingKind::RevocationDataRejected { certificate, .. } if *certificate == of_signer);
        assert!(!kinds(report.findings()).iter().any(is_about_signer));
        assert_eq!(verdict(&report), PASSED);
    }
}

#[test]
fn a_row_of_responders_is_followed_only_so_far() {
    let row = |length: usize| {
        let responders: Vec<_> = (0..length)
            .map(|at| {
                issue_der(KEY, "intermediate", |tbs| {
                    tbs[SUBJECT] = name(UTF8, "rades test", &format!("responder {at}"));
                    tbs[common::issue::SERIAL] = tlv(0x02, &[1 + u8::try_from(at).unwrap()]);
                    answers_ocsp(tbs, &[]);
                })
            })
            .collect();
        let mut about = signer();
        let mut responses = Vec::new();
        for responder in &responders {
            responses.push(answer(responder, &about).sign());
            about.clone_from(responder);
        }
        responses.push(OcspBuilder::of("intermediate", &about).sign());
        verdict(&judged(&signer(), &[], &[], &responses))
    };
    assert_eq!(row(8), PASSED);
    assert_eq!(row(200), GENERAL_FAILURE);
}

#[test]
fn a_weak_algorithm_on_the_certificate_of_the_responder_is_a_finding() {
    let responder = common::issue::issue_der_with_sha1(KEY, "intermediate", |tbs| {
        answers_ocsp(tbs, &[nocheck()]);
    });
    let response = answer(&responder, &signer()).sign();
    let report = judged(&signer(), &[], &[], &[response]);
    assert_eq!(kinds(report.findings()).len(), 1, "{:?}", report.findings());
    assert_eq!(verdict(&report), "INDETERMINATE/CRYPTO_CONSTRAINTS_FAILURE_NO_POE");
}
