//! The work limit, which is low here.

use std::time::Duration;

use super::super::{
    Context, Finding, FindingKind, Indication, SignatureReport, SubIndication, ValidationMaterial,
};
use crate::{Certificate, Crl, cades};

/// 2026-10-21T12:00:00Z, within the validity of the test PKI.
const NOW: Duration = Duration::from_secs(1_792_584_000);
const INTERMEDIATE: &str = include_str!("../../../tests/pki/intermediate.crt");
const ROOT: &str = include_str!("../../../tests/pki/root.crt");
/// Issued on 2026-12-01, which is no fault.
const INTERMEDIATE_CRL: &[u8] = include_bytes!("../../../tests/pki/intermediate.crl");
const ROOT_CRL: &[u8] = include_bytes!("../../../tests/pki/root.crl");
/// Signed by `signer-rsa` and `signer-ecdsa`.
const CO_SIGNED: &[u8] = include_bytes!("../../../tests/cades/bb-attached-rsa-cosign-ecdsa.p7m");

/// `count` certificates that say to be of the intermediate CA, with the key of the root.
fn decoys(count: u8) -> Vec<Certificate> {
    let certificate = |pem| Certificate::from_pem(pem).unwrap();
    let point = |certificate: &Certificate| {
        let tbs = certificate.inner().tbs_certificate();
        let key = &tbs.subject_public_key_info().subject_public_key;
        key.raw_bytes().to_vec()
    };
    let intermediate = certificate(INTERMEDIATE);
    let mut der = intermediate.der().to_vec();
    let mut replace = |from: &[u8], to: &[u8]| {
        let at = der.windows(from.len()).position(|w| w == from).unwrap();
        der[at..at + to.len()].copy_from_slice(to);
        at
    };
    replace(&point(&intermediate), &point(&certificate(ROOT)));
    let serial = intermediate.serial_number();
    let at = replace(serial, serial);
    let decoy = |serial| {
        der[at + 1] = serial;
        Certificate::from_der(&der).unwrap()
    };
    (1..=count).map(decoy).collect()
}

/// `count` CRLs of the intermediate CA with another signature each.
fn forged_crls(count: u8) -> Vec<Crl> {
    let forged = |by| {
        let mut der = INTERMEDIATE_CRL.to_vec();
        *der.last_mut().unwrap() ^= by;
        Crl::from_der(&der).unwrap()
    };
    (1..=count).map(forged).collect()
}

fn validate(decoys: Vec<Certificate>, crls: Vec<Crl>) -> Vec<SignatureReport> {
    let mut material = ValidationMaterial::new();
    for decoy in decoys {
        material.add_certificate(decoy);
    }
    material.add_certificate(Certificate::from_pem(INTERMEDIATE).unwrap());
    let standing = [INTERMEDIATE_CRL, ROOT_CRL].map(|der| Crl::from_der(der).unwrap());
    for crl in crls.into_iter().chain(standing) {
        material.add_crl(crl);
    }
    let anchors = [Certificate::from_pem(ROOT).unwrap()];
    let context = Context::new(NOW)
        .trust_anchors(&anchors)
        .material(&material);
    let report = cades::decode(CO_SIGNED).unwrap().validate(&context);
    report.signatures().to_vec()
}

/// Whether each signature has a chain or, if not, only reached the work limit.
fn chained(decoys: Vec<Certificate>) -> Vec<bool> {
    let reports = validate(decoys, Vec::new());
    let chained = reports.iter().map(|report| {
        let kinds: Vec<_> = report.findings().iter().map(Finding::kind).collect();
        let indication = report.verdict().indication();
        if let Some(chain) = report.chain() {
            assert!(chain.certificates().len() == 3 && kinds.is_empty());
            assert_eq!(indication, Indication::TotalPassed);
        } else {
            assert_eq!(kinds, [&FindingKind::ChainWorkLimitReached]);
            let custom = Indication::Indeterminate(SubIndication::Custom);
            assert_eq!(indication, custom);
        }
        report.chain().is_some()
    });
    chained.collect()
}

#[test]
fn a_work_limit_reached_is_a_finding() {
    assert_eq!(chained(decoys(1)), [true, true]);
    assert_eq!(chained(decoys(8)), [false, false]);
}

#[test]
fn the_signatures_of_an_input_share_the_work_limit() {
    assert_eq!(chained(decoys(2)), [true, false]);
}

#[test]
fn revocation_data_takes_of_the_work_limit() {
    let has_chain = |crls| {
        let reports = validate(Vec::new(), forged_crls(crls));
        let has_chain = |report: &SignatureReport| report.chain().is_some();
        reports.iter().map(has_chain).collect::<Vec<_>>()
    };
    // The second signer needs nothing verified again.
    assert_eq!(has_chain(2), [true, true]);
    assert_eq!(has_chain(8), [false, false]);
}

#[test]
fn looking_for_a_better_chain_past_the_work_limit_keeps_the_first() {
    let anchors = [Certificate::from_pem(ROOT).unwrap()];
    let co_signed = cades::decode(CO_SIGNED).unwrap();
    let chained = |decoys_given, vouched: Option<Duration>| {
        let mut material = ValidationMaterial::new();
        for certificate in decoys(decoys_given) {
            material.add_certificate(certificate);
        }
        material.add_certificate(Certificate::from_pem(INTERMEDIATE).unwrap());
        // With no CRL, the first chain has a finding.
        let context = Context::new(NOW)
            .trust_anchors(&anchors)
            .material(&material);
        let context = vouched.map_or(context, |time| context.existed_at(time));
        let report = co_signed.validate(&context);
        report.signatures()[0].chain().is_some()
    };
    let earlier = NOW.checked_sub(Duration::from_secs(1));
    let given = 0..=8;
    let without: Vec<_> = given.clone().map(|count| chained(count, None)).collect();
    let with: Vec<_> = given.map(|count| chained(count, earlier)).collect();
    assert!(without.contains(&true) && without.contains(&false));
    assert_eq!(with, without);
}

#[test]
fn a_certificate_given_many_times_is_tried_once() {
    let decoy = decoys(1).remove(0);
    assert_eq!(chained(vec![decoy; 20]), [true, true]);
}
