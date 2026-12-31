//! A signing certificate that the signature does not carry, found in the material.

use crate::common;

use std::time::Duration;

use common::cms::{signer_infos, tlv, with_signer_infos, with_unsigned};
use common::foreign::Foreign;
use common::pades::RSA_SHA256;
use common::token::original;
use common::xades::{HandMade, XADES_132};
use rades::cades::{self, Certificates, Content};
use rades::jades::Jws;
use rades::validation::{
    Context, Finding, FindingKind, Indication, SignatureReport, TimeStampReport, ValidationMaterial,
};
use rades::xades::Document;
use rades::{Certificate, SigningTime, pades};

/// 2026-10-21T12:00:00Z, within the validity of the test PKI.
const TIME: u64 = 1_792_584_000;
const NOW: Duration = Duration::from_secs(TIME);

fn material(names: &[&str]) -> ValidationMaterial {
    let mut material = ValidationMaterial::new();
    for name in names {
        material.add_certificate(common::certificate(name));
    }
    for crl in common::standing_crls() {
        material.add_crl(crl);
    }
    material
}

/// Asserts that the signature of `signer-rsa` gets from the material what it does not carry.
fn assert_found(validate: impl Fn(&Context<'_>) -> SignatureReport) {
    let anchors = [common::certificate("root")];
    let context = Context::new(NOW).trust_anchors(&anchors);

    let other = material(&["signer-ecdsa", "intermediate"]);
    for unresolved in [context, context.material(&other)] {
        let report = validate(&unresolved);
        assert_eq!(report.summary().signing_certificate(), None);
        assert!(has(&report, &FindingKind::NoSigningCertificateFound));
    }

    let material = material(&["signer-ecdsa", "signer-rsa", "intermediate"]);
    let report = validate(&context.material(&material));
    let signer = common::certificate("signer-rsa");
    assert_eq!(report.summary().signing_certificate(), Some(&signer));
    assert_eq!(chain_length(&report), 3);
    assert_eq!(report.verdict().indication(), Indication::TotalPassed);
    assert!(!has(&report, &FindingKind::NoSigningCertificateFound));
    assert!(!has(&report, &FindingKind::SigCryptoFailure));

    // Without anchors the signature is still verified with it.
    let report = validate(&Context::new(NOW).material(&material));
    assert_eq!(report.summary().signing_certificate(), Some(&signer));
}

fn has(report: &SignatureReport, kind: &FindingKind) -> bool {
    report.findings().iter().any(|finding| finding.kind() == kind)
}

fn chain_length(report: &SignatureReport) -> usize {
    report.chain().map_or(0, |chain| chain.certificates().len())
}

fn first(report: &rades::validation::ValidationReport) -> SignatureReport {
    report.signatures()[0].clone()
}

#[test]
fn cades() {
    let signature = common::read("cades/bb-detached-rsa-sha256-nocert.p7m");
    let content = common::read("cades/content.txt");
    assert_found(|context| {
        let detached = context.detached_content(&content);
        first(&cades::decode(&signature).unwrap().validate(&detached))
    });
}

#[test]
fn pades() {
    let pdf = Foreign::default().build(|covered| {
        let certificate = common::certificate("signer-rsa");
        let pending = cades::sign(
            Content::Detached(covered),
            &certificate,
            RSA_SHA256,
            SigningTime::from_unix_seconds(TIME).unwrap(),
            &cades::Options::default().certificates(Certificates::None),
        )
        .unwrap();
        let value = common::sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
        pending.complete(&[value]).unwrap()
    });
    assert_found(|context| {
        let report = pades::Document::open(&pdf).unwrap().validate(context);
        report.signatures()[0].1.clone()
    });
}

#[test]
fn xades() {
    let signature = HandMade {
        key_info: String::new(),
        ..HandMade::new(XADES_132)
    }
    .build();
    assert_found(|context| {
        let document = Document::open(signature.as_bytes()).unwrap();
        first(&document.validate(context))
    });
}

#[test]
fn jades() {
    let signature = common::read("jades/flattened-rs256-no-certificate.json");
    assert_found(|context| first(&Jws::open(&signature).unwrap().validate(context)));
}

/// A signature time stamp whose token does not carry the certificate of the TSA.
#[test]
fn a_time_stamp() {
    let tsa = common::certificate_der("tsa");
    let token = common::substitute(&original("bt-detached-rsa"), &tsa, b"");
    let signature = common::read("cades/bb-detached-rsa-sha256.p7m");
    let oid = b"\x06\x0b\x2a\x86\x48\x86\xf7\x0d\x01\x09\x10\x02\x0e";
    let stamp = tlv(0x30, &[&oid[..], &tlv(0x31, &token)].concat());
    let info = with_unsigned(&signer_infos(&signature)[0], &stamp);
    let signature = with_signer_infos(&signature, &[info]);
    let content = common::read("cades/content.txt");
    let stamp = |material: &ValidationMaterial| -> TimeStampReport {
        let detached = Context::new(NOW)
            .detached_content(&content)
            .material(material);
        let report = first(&cades::decode(&signature).unwrap().validate(&detached));
        report.signature_time_stamps()[0].clone()
    };

    let unidentified = |report: &TimeStampReport| {
        let mut kinds = report.findings().iter().map(Finding::kind);
        kinds.any(|kind| *kind == FindingKind::NoSigningCertificateFound)
    };
    let without = stamp(&material(&["signer-rsa"]));
    assert!(unidentified(&without));
    assert_eq!(without.tsa_certificate(), None);
    let with = stamp(&material(&["tsa"]));
    assert!(!unidentified(&with));
    let expected: Certificate = common::certificate("tsa");
    assert_eq!(with.tsa_certificate(), Some(&expected));
}
