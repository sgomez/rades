//! The rules of path validation (RFC 5280, section 6.1), each broken by a generated chain.

use crate::chain::{certificates, material, report, sign, stamped};
use crate::common;

use std::time::Duration;

use common::cms::tlv;
use common::crl::CrlBuilder;
use common::issue::{UTF8, VALIDITY, extension, issue, name, set_extensions};
use rades::validation::{
    Context, Finding, FindingKind, PathRule, SignatureReport, ValidationMaterial, Verdict,
};
use rades::{Certificate, ObjectIdentifier};

/// 2026-12-31T00:00:00Z, when the certificates of the test PKI and the cases of revocation are valid.
pub(crate) const NOW: Duration = Duration::from_secs(1_798_675_200);
/// Signed by `signer-rsa`, without the certificate of its CA.
const SIGNATURE: &str = "cades/bb-attached-rsa-sha256.p7m";
const GENERAL_FAILURE: &str = "INDETERMINATE/CERTIFICATE_CHAIN_GENERAL_FAILURE";

const BASIC_CONSTRAINTS: &str = "2.5.29.19";
const NO_REV_AVAIL: &str = "2.5.29.56";
const NULL: &[u8] = b"\x05\x00";

/// That of a signature under the root of the test PKI.
pub(crate) fn under_root(signature: &[u8], cas: &[Certificate]) -> SignatureReport {
    let anchors = [common::certificate("root")];
    let material = material(cas.to_vec());
    let context = Context::new(NOW).trust_anchors(&anchors).material(&material);
    report(signature, &context)
}

/// The same with a CRL of each of `cas`, which [`common::issue::chain`] generated.
pub(crate) fn under_root_listing(signature: &[u8], cas: &[Certificate]) -> SignatureReport {
    let anchors = [common::certificate("root")];
    let mut material = material(cas.to_vec());
    for ca in cas {
        let common_name = &ca.subject_attributes().last().unwrap().1;
        let subject = name(UTF8, "rades test", common_name);
        material.add_crl(CrlBuilder::named(&subject, "intermediate").sign());
    }
    let context = Context::new(NOW).trust_anchors(&anchors).material(&material);
    report(signature, &context)
}

pub(crate) fn kinds(findings: &[Finding]) -> Vec<&FindingKind> {
    findings.iter().map(Finding::kind).collect()
}

pub(crate) fn fault(certificate: &Certificate, rule: PathRule) -> FindingKind {
    let certificate = certificate.sha256();
    FindingKind::PathFault { certificate, rule }
}

/// Asserts that `rule` alone, broken by `certificate`, is found and keeps it from passing.
pub(crate) fn assert_fault(findings: &[Finding], verdict: &Verdict, certificate: &Certificate, rule: PathRule) {
    let expected = fault(certificate, rule);
    assert_eq!(kinds(findings), [&expected]);
    assert_eq!(kinds(verdict.causes()), [&expected]);
    assert_eq!(verdict.indication().to_string(), GENERAL_FAILURE);
}

/// Checks a signature of `tests/revocation`, which has the certificates of its CAs, with `crls`.
pub(crate) fn assert_case(file: &str, crls: &[&str], at_fault: &str, rule: PathRule) {
    let anchors = [common::revocation::certificate("root")];
    let mut material = ValidationMaterial::new();
    let crls = crls.iter().map(|crl| common::crl(&format!("revocation/{crl}.crl")));
    crls.for_each(|crl| material.add_crl(crl));
    let context = Context::new(NOW).trust_anchors(&anchors).material(&material);
    let report = report(&common::read(&format!("revocation/{file}.p7m")), &context);
    let certificate = common::revocation::certificate(at_fault);
    assert_fault(report.findings(), report.verdict(), &certificate, rule);
    assert!(certificates(report.chain()).contains(&certificate));
}

/// The intermediate CA of the test PKI with other extensions.
fn intermediate(extensions: &[Vec<u8>]) -> Certificate {
    issue("intermediate", "root", |tbs| set_extensions(tbs, extensions))
}

fn assert_ca_fault(ca: Certificate, rule: PathRule) {
    let cas = [ca];
    let report = under_root(&common::read(SIGNATURE), &cas);
    assert_fault(report.findings(), report.verdict(), &cas[0], rule);
}

const fn unknown(extension: &str) -> PathRule {
    let extension = ObjectIdentifier::new_unwrap(extension);
    PathRule::CriticalExtension { extension }
}

fn no_rev_avail() -> Vec<u8> {
    extension(NO_REV_AVAIL, false, NULL)
}

#[test]
fn a_ca_out_of_its_validity() {
    // Its validity, and when it issued a CRL within it.
    for (validity, issued) in [
        ([b"261021114038Z", b"261220000000Z"], "20261215000000Z"),
        ([b"270101000000Z", b"280101000000Z"], "20270601000000Z"),
    ] {
        let ca = issue("intermediate", "root", |tbs| {
            tbs[VALIDITY] = tlv(0x30, &validity.map(|time| tlv(0x17, time)).concat());
        });
        let crl = CrlBuilder::of("intermediate").issued(issued).next_update(Some("20271201000000Z")).sign();
        let mut material = material([ca.clone()]);
        material.add_crl(crl.clone());
        let anchors = [common::certificate("root")];
        let context = Context::new(NOW).trust_anchors(&anchors).material(&material);
        let report = report(&common::read(SIGNATURE), &context);
        let issuer_outside = FindingKind::RevocationIssuerOutsideValidity {
            certificate: report.summary().signing_certificate().unwrap().sha256(),
            data: crl.sha256(),
            issuer: ca.sha256(),
        };
        let causes = kinds(report.verdict().causes());
        assert_eq!(causes, [&issuer_outside, &fault(&ca, PathRule::CaValidity)]);
    }
}

#[test]
fn an_issuer_that_is_no_ca() {
    assert_case("bb-ca-not-ca", &["root-good", "ca-not-ca"], "ca-not-ca", PathRule::BasicConstraints);
    // Without `cA`, and with a value that is not one.
    for value in [&b"\x30\x00"[..], NULL] {
        let ca = intermediate(&[extension(BASIC_CONSTRAINTS, true, value)]);
        assert_ca_fault(ca, PathRule::BasicConstraints);
    }
}

#[test]
fn a_path_longer_than_a_ca_allows() {
    assert_case("bb-path-length", &["root-good", "ca-good", "ca-sub"], "ca", PathRule::PathLength);
}

#[test]
fn a_ca_without_key_cert_sign() {
    let crls = ["root-good", "ca-no-cert-sign"];
    assert_case("bb-ca-no-cert-sign", &crls, "ca-no-cert-sign", PathRule::KeyCertSign);
}

#[test]
fn an_unknown_critical_extension_in_a_ca_or_the_signer() {
    assert_case("bb-ca-critical", &["root-good", "ca-critical"], "ca-critical", unknown("1.2.3.4.5"));
    assert_case("bb-signer-critical", &["root-good", "ca-good"], "signer-critical", unknown("1.2.3.4.5"));
    let known = intermediate(&[extension("1.2.3.4.5", false, NULL)]);
    let report = under_root(&common::read(SIGNATURE), &[known]);
    assert_eq!(kinds(report.findings()), [] as [&FindingKind; 0]);
}

#[test]
fn no_rev_avail_in_a_ca() {
    assert_ca_fault(intermediate(&[no_rev_avail()]), PathRule::NoRevAvailInCa);
    let ca = extension(BASIC_CONSTRAINTS, true, b"\x30\x03\x01\x01\xff");
    assert_signer(std::slice::from_ref(&ca), None);
    assert_signer(&[no_rev_avail(), ca], Some(PathRule::NoRevAvailInCa));
}

/// Checks a signature whose certificate, issued by the intermediate CA, has `extensions`.
fn assert_signer(extensions: &[Vec<u8>], rule: Option<PathRule>) {
    let signer = issue("signer-rsa", "intermediate", |tbs| set_extensions(tbs, extensions));
    let signature = sign(&signer, Vec::new());
    let report = under_root(&signature, &[common::certificate("intermediate")]);
    match rule {
        Some(rule) => assert_fault(report.findings(), report.verdict(), &signer, rule),
        None => assert_eq!(report.verdict().indication().to_string(), "TOTAL-PASSED"),
    }
}

#[test]
fn no_rev_avail_next_to_a_pointer_to_revocation_data() {
    let url = tlv(0x86, b"http://test.invalid");
    let points = tlv(0x30, &tlv(0x30, &tlv(0xa0, &tlv(0xa0, &url))));
    let access = |method: &[u8]| tlv(0x30, &tlv(0x30, &[method, &url].concat()));
    let ocsp = access(b"\x06\x08\x2b\x06\x01\x05\x05\x07\x30\x01");
    let ca_issuers = access(b"\x06\x08\x2b\x06\x01\x05\x05\x07\x30\x02");
    let rule = Some(PathRule::NoRevAvailWithRevocationPointer);
    for (id, value, rule) in [
        ("2.5.29.31", &points, rule),
        ("2.5.29.46", &points, rule),
        ("1.3.6.1.5.5.7.1.1", &ocsp, rule),
        ("1.3.6.1.5.5.7.1.1", &ca_issuers, None),
    ] {
        let pointer = extension(id, false, value);
        assert_signer(std::slice::from_ref(&pointer), None);
        assert_signer(&[no_rev_avail(), pointer], rule);
    }
    assert_signer(&[no_rev_avail()], None);
}

#[test]
fn a_time_stamp_whose_ca_has_a_fault() {
    let anchors = [common::certificate("intermediate")];
    let tsa_anchors = [common::certificate("root")];
    let cas = [intermediate(&[no_rev_avail()])];
    let material = material(cas.clone());
    let context = Context::new(NOW)
        .trust_anchors(&anchors)
        .tsa_trust_anchors(&tsa_anchors)
        .material(&material);
    let report = report(&stamped(&common::read(SIGNATURE)), &context);
    let stamp = &report.signature_time_stamps()[0];
    assert_fault(stamp.findings(), stamp.verdict(), &cas[0], PathRule::NoRevAvailInCa);
    assert_eq!(report.verdict().indication().to_string(), "TOTAL-PASSED");
}
