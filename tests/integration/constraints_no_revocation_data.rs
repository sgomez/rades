//! What is forgiven, and what is not, when the caller does not require revocation data.

use crate::chain::{certificates, report, sign, stamped};
use crate::common;
use crate::ocsp_status::{certificate, kinds, missing, rejected};

use std::collections::HashSet;
use std::time::Duration;

use common::cms::tlv;
use common::crl::CrlBuilder;
use common::issue::{ISSUER, SUBJECT, UTF8, VALIDITY, extension, issue, issue_der, name, set_extensions};
use common::ocsp::{OcspBuilder, answers_ocsp, nocheck, responder};
use rades::ocsp::OcspResponse;
use rades::validation::{
    Constraints, Context, FindingKind, MissingMaterial, ResponderFault, RevocationDataFault,
    SignatureReport, ValidationMaterial,
};
use rades::{Certificate, Crl, cades};

/// 2026-12-31T00:00:00Z.
const NOW: Duration = Duration::from_secs(1_798_675_200);
/// 2026-12-20T00:00:00Z.
const THEN: &str = "20261220000000Z";
const JUST_BEFORE: Duration = Duration::from_secs(1_797_724_799);
const PASSED: &str = "TOTAL-PASSED";
const REVOKED: &str = "INDETERMINATE/REVOKED_NO_POE";
const RESPONDER: &str = "signer-ecdsa";

fn der(name: &str) -> Vec<u8> {
    common::certificate_der(name)
}

fn signer() -> Certificate {
    common::certificate("signer-rsa")
}

fn ca() -> Certificate {
    common::certificate("intermediate")
}

fn of_ca() -> CrlBuilder<'static> {
    CrlBuilder::of("intermediate")
}

fn of_root() -> CrlBuilder<'static> {
    CrlBuilder::of("root")
}

fn material(cas: &[Certificate], crls: &[Crl], responses: &[OcspResponse]) -> ValidationMaterial {
    let mut material = ValidationMaterial::new();
    for ca in cas {
        material.add_certificate(ca.clone());
    }
    for crl in crls {
        material.add_crl(crl.clone());
    }
    for response in responses {
        material.add_ocsp_response(response.clone());
    }
    material
}

fn offline(context: Context<'_>) -> Context<'_> {
    context.constraints(Constraints::new().with_optional_revocation_data())
}

/// The reports of a signature of `signer` under the root with revocation data required and without.
fn both(signer: &Certificate, material: &ValidationMaterial) -> [SignatureReport; 2] {
    let anchors = [common::certificate("root")];
    let context = Context::new(NOW).trust_anchors(&anchors).material(material);
    let signature = sign(signer, Vec::new());
    [context, offline(context)].map(|context| report(&signature, &context))
}

fn indication(report: &SignatureReport) -> String {
    report.verdict().indication().to_string()
}

/// Asserts that the causes of the strict verdict are the waived findings of a passed one.
fn assert_forgiven(material: &ValidationMaterial, forgiven: &[FindingKind]) {
    let [strict, relaxed] = both(&signer(), material);
    assert_eq!(strict.findings(), relaxed.findings());
    assert_eq!(strict.verdict().waived(), []);
    assert_eq!(relaxed.verdict().waived(), strict.verdict().causes());
    assert_eq!(relaxed.verdict().causes(), []);
    assert_eq!(indication(&relaxed), PASSED);
    assert_eq!(kinds(relaxed.verdict().waived()), forgiven);
}

/// Asserts that the verdict is the same with revocation data required and without.
fn assert_counts(signer: &Certificate, material: &ValidationMaterial, expected: &str) {
    let [strict, relaxed] = both(signer, material);
    assert_eq!(indication(&strict), expected);
    assert_eq!(strict.findings(), relaxed.findings());
    assert_eq!(strict.verdict().indication(), relaxed.verdict().indication());
}

#[test]
fn missing_and_stale_data_is_waived_for_the_whole_chain() {
    let (of_signer, of_its_ca) = (missing(&der("signer-rsa")), missing(&der("intermediate")));
    assert_forgiven(&material(&[ca()], &[], &[]), &[of_signer, of_its_ca.clone()]);
    let stale = of_ca().next_update(Some(THEN)).sign();
    let not_fresh = FindingKind::RevocationDataNotFresh {
        certificate: signer().sha256(),
        data: stale.sha256(),
        next_update: stale.next_update(),
    };
    assert_forgiven(&material(&[ca()], &[stale], &[]), &[not_fresh, of_its_ca]);
}

#[test]
fn the_data_of_a_tsa_and_of_a_responder_is_waived_too() {
    let anchors = [common::certificate("root")];
    let given = material(&[ca()], &[], &[]);
    let context = offline(Context::new(NOW).trust_anchors(&anchors).material(&given));
    let found = report(&stamped(&sign(&signer(), Vec::new())), &context);
    let stamp = found.signature_time_stamps()[0].verdict();
    assert_eq!(stamp.indication().to_string(), PASSED);
    assert_eq!(kinds(stamp.waived()), [missing(&der("tsa")), missing(&der("intermediate"))]);

    let certificate = responder(RESPONDER, "intermediate", &[]);
    let response = OcspBuilder::by(RESPONDER, &certificate, "intermediate", &der("signer-rsa"));
    let own = OcspBuilder::of("intermediate", &certificate).next_update(Some(THEN)).sign();
    let responses = [response.embedding(&certificate).sign(), own.clone()];
    let not_fresh = FindingKind::RevocationDataNotFresh {
        certificate: Certificate::from_der(&certificate).unwrap().sha256(),
        data: own.sha256(),
        next_update: Some(JUST_BEFORE + Duration::from_secs(1)),
    };
    assert_forgiven(&material(&[ca()], &[of_root().sign()], &responses), &[not_fresh]);
}

#[test]
fn a_certificate_known_to_be_revoked_or_on_hold_counts() {
    for (reason, expected) in [(1, REVOKED), (6, "INDETERMINATE/TRY_LATER")] {
        let crl = of_ca().revoking(&signer(), THEN, Some(reason)).sign();
        let given = material(&[ca()], &[of_root().sign(), crl], &[]);
        assert_counts(&signer(), &given, expected);
    }
    let crl = of_root().revoking(&ca(), THEN, Some(1)).sign();
    let given = material(&[ca()], &[of_ca().sign(), crl], &[]);
    assert_counts(&signer(), &given, "INDETERMINATE/REVOKED_CA_NO_POE");
}

#[test]
fn everything_else_about_the_chain_counts() {
    let of_expired = |name, issuer| {
        issue(name, issuer, |tbs| {
            let validity = [tlv(0x17, b"261021114038Z"), tlv(0x17, b"261220000000Z")];
            tbs[VALIDITY] = tlv(0x30, &validity.concat());
        })
    };
    // Whether it was revoked before it expired is not known.
    let given = material(&[ca()], &[of_root().sign()], &[]);
    let anchors = [common::certificate("root")];
    let context = Context::new(NOW).trust_anchors(&anchors).material(&given);
    let signature = sign(&of_expired("signer-rsa", "intermediate"), Vec::new());
    let found = report(&signature, &offline(context).existed_at(JUST_BEFORE));
    assert_eq!(indication(&found), "INDETERMINATE/OUT_OF_BOUNDS_NO_POE");
    assert_eq!(found.verdict().waived().len(), 1);

    let given = material(&[of_expired("intermediate", "root")], &[of_root().sign(), of_ca().sign()], &[]);
    assert_counts(&signer(), &given, "INDETERMINATE/REVOCATION_OUT_OF_BOUNDS_NO_POE");
    let given = material(&[ca()], &[of_root().sign(), of_ca().sign_with_sha1()], &[]);
    assert_counts(&signer(), &given, "INDETERMINATE/CRYPTO_CONSTRAINTS_FAILURE_NO_POE");
    assert_counts(&signer(), &material(&[], &[], &[]), "INDETERMINATE/NO_CERTIFICATE_CHAIN_FOUND");
}

#[test]
fn what_is_forgiven_is_still_asked_for() {
    let anchors = [common::certificate("root")];
    let signature = cades::decode(&stamped(&sign(&signer(), Vec::new()))).unwrap();
    let stale = of_ca().next_update(Some(THEN)).sign();
    // The stale CRL was still fresh at the time of the stamp, which passes.
    let of_all = &["signer-rsa", "intermediate", "tsa"][..];
    for (crls, of) in [(&[][..], of_all), (&[stale], &of_all[1..])] {
        let given = material(&[ca()], crls, &[]);
        let context = Context::new(NOW).trust_anchors(&anchors).material(&given);
        let relaxed = signature.validate(&offline(context)).missing();
        let asked: HashSet<_> = relaxed
            .iter()
            .map(|entry| match entry {
                MissingMaterial::RevocationData { certificate, .. } => certificate.sha256(),
                other => panic!("{other:?}"),
            })
            .collect();
        let of = of.iter().map(|name| common::certificate(name).sha256());
        assert_eq!(asked, of.collect());
    }
}

#[test]
fn a_path_whose_data_is_missing_or_stale_goes_before_one_that_counts_against() {
    // The same CA under two roots: what one says counts against it, and the other says nothing new.
    let of_other = |tbs: &mut Vec<Vec<u8>>, field| tbs[field] = name(UTF8, "rades test", "other CA");
    let crossed = issue("intermediate", "root", |tbs| of_other(tbs, ISSUER));
    let anchors = [common::certificate("root"), issue("root", "root", |tbs| of_other(tbs, SUBJECT))];
    let other_name = name(UTF8, "rades test", "other CA");
    let stale = CrlBuilder::named(&other_name, "root").next_update(Some(THEN)).sign();
    let weak = of_root().sign_with_sha1();
    let revoking = of_root().revoking(&ca(), THEN, Some(1)).sign();
    for crls in [&[weak.clone()][..], &[revoking], &[weak.clone(), stale]] {
        for cas in [[ca(), crossed.clone()], [crossed.clone(), ca()]] {
            let given = material(&cas, &[&[of_ca().sign()], crls].concat(), &[]);
            let context = Context::new(NOW).trust_anchors(&anchors).material(&given);
            let found = report(&sign(&signer(), Vec::new()), &offline(context));
            assert_eq!(certificates(found.chain())[1], crossed);
            assert_eq!(indication(&found), PASSED);
            assert_eq!(found.verdict().waived().len(), 1);
        }
    }
}

#[test]
fn a_path_with_nothing_to_forgive_goes_first() {
    let id = "0.4.0.194121.2.1";
    let exempt = issue("intermediate", "root", |tbs| {
        set_extensions(tbs, &[extension(id, false, b"\x05\x00")]);
    });
    for cas in [[ca(), exempt.clone()], [exempt.clone(), ca()]] {
        let [_, found] = both(&signer(), &material(&cas, &[of_ca().sign()], &[]));
        assert_eq!(certificates(found.chain())[1], exempt);
        assert_eq!(found.verdict().waived(), []);
    }
}

/// A responder without `ocsp-nocheck` and its response about the signer, before signing it.
fn unproven() -> (Vec<u8>, OcspBuilder) {
    let certificate = responder(RESPONDER, "intermediate", &[]);
    let response = OcspBuilder::by(RESPONDER, &certificate, "intermediate", &der("signer-rsa"));
    let response = response.embedding(&certificate);
    (certificate, response)
}

#[test]
fn a_revocation_told_by_a_responder_of_unknown_status_counts_if_nothing_else_tells() {
    let (of_responder, response) = unproven();
    let revoking = response.revoking(THEN, 1).sign();
    let given = material(&[ca()], &[of_root().sign()], std::slice::from_ref(&revoking));
    let [strict, relaxed] = both(&signer(), &given);
    assert_eq!(indication(&strict), "INDETERMINATE/CERTIFICATE_CHAIN_GENERAL_FAILURE");
    assert_eq!(indication(&relaxed), REVOKED);
    let [cause] = &kinds(relaxed.verdict().causes())[..] else {
        panic!("{:?}", relaxed.verdict())
    };
    assert!(matches!(cause, FindingKind::CertificateRevoked { .. }));
    assert_eq!(kinds(relaxed.verdict().waived()), [missing(&of_responder)]);
    assert_eq!(relaxed.findings().len(), 2);

    // Data that is proven decides, whatever its age.
    let older = OcspBuilder::of("intermediate", &der("signer-rsa")).issued("20261201000000Z").sign();
    let given = material(&[ca()], &[of_root().sign()], &[older, revoking]);
    let [strict, relaxed] = both(&signer(), &given);
    assert_eq!([indication(&strict), indication(&relaxed)], [PASSED; 2]);
}

#[test]
fn a_good_response_of_a_responder_of_unknown_status_does_not_count() {
    let (of_responder, response) = unproven();
    let response = response.sign();
    let given = material(&[ca()], &[of_root().sign()], std::slice::from_ref(&response));
    let [_, relaxed] = both(&signer(), &given);
    let fault = RevocationDataFault::Responder { fault: ResponderFault::StatusUnknown };
    let signer_der = der("signer-rsa");
    let found = [rejected(&signer_der, &response, fault), missing(&signer_der)];
    assert_eq!(kinds(relaxed.findings()), found);
    assert_eq!(indication(&relaxed), PASSED);
    assert_ne!(certificate(&of_responder), signer());

    // Nor does what a revoked responder says, whatever it is.
    let (_, response) = unproven();
    let own = OcspBuilder::of("intermediate", &of_responder).revoking(THEN, 1).sign();
    let given = material(&[ca()], &[of_root().sign()], &[response.revoking(THEN, 1).sign(), own]);
    let [_, relaxed] = both(&signer(), &given);
    assert_eq!(indication(&relaxed), PASSED);
}

#[test]
fn a_responder_that_has_expired_since_counts_against() {
    let expired = issue_der(RESPONDER, "intermediate", |tbs| {
        let validity = [tlv(0x17, b"261021114038Z"), tlv(0x17, b"261220000000Z")];
        tbs[VALIDITY] = tlv(0x30, &validity.concat());
        answers_ocsp(tbs, &[nocheck()]);
    });
    let response = OcspBuilder::by(RESPONDER, &expired, "intermediate", &der("signer-rsa"));
    let given = material(&[ca()], &[of_root().sign()], &[response.embedding(&expired).sign()]);
    assert_counts(&signer(), &given, "INDETERMINATE/REVOCATION_OUT_OF_BOUNDS_NO_POE");
}
