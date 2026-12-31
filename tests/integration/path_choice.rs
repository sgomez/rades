//! Which chain is chosen of several that reach a trust anchor.

use crate::chain::{certificates, material, report, sign, stamped};
use crate::common;

use std::time::Duration;

use common::cms::{children, tlv};
use common::crl::CrlBuilder;
use common::issue::{ISSUER, PUBLIC_KEY, SUBJECT, UTF8, extension, issue, issue_with_sha1, name, set_extensions};
use rades::{Certificate, Crl};
use rades::asic::Container;
use rades::jades::Jws;
use rades::pades;
use rades::validation::{
    Context, FileReport, Finding, FindingKind, Material, PathRule, SignatureReport,
};
use rades::xades;

/// 2026-10-21T12:00:00Z, within the validity of the test PKI.
const NOW: Duration = Duration::from_secs(1_792_584_000);
/// 2012-07-31T00:00:00Z, the last day SHA-1 was reliable.
const SHA1_END: Duration = Duration::from_secs(1_343_692_800);
const PASSED: &str = "TOTAL-PASSED";
const NO_REV_AVAIL: &str = "2.5.29.56";
const NULL: &[u8] = b"\x05\x00";

fn no_rev_avail() -> Vec<u8> {
    extension(NO_REV_AVAIL, false, NULL)
}

fn ca_name(common_name: &str) -> Vec<u8> {
    name(UTF8, "rades test", common_name)
}

/// A CA that `issuer` certifies with the key `signed_by`, allowing `path_length` CAs below it.
struct Ca<'a> {
    subject: &'a [u8],
    key: &'a str,
    issuer: &'a [u8],
    signed_by: &'a str,
    path_length: u8,
}

impl Ca<'_> {
    fn issue(&self) -> Certificate {
        issue("intermediate", self.signed_by, |tbs| {
            tbs[SUBJECT] = self.subject.to_vec();
            tbs[ISSUER] = self.issuer.to_vec();
            tbs[PUBLIC_KEY] = common::certificate_spki(self.key);
            let constraints = [&b"\x01\x01\xff\x02\x01"[..], &[self.path_length]].concat();
            set_extensions(tbs, &[extension("2.5.29.19", true, &tlv(0x30, &constraints))]);
        })
    }
}

fn subject(name: &str) -> Vec<u8> {
    children(&children(&common::certificate_der(name))[0])[SUBJECT].clone()
}

fn kinds(report: &SignatureReport) -> Vec<&FindingKind> {
    report.findings().iter().map(Finding::kind).collect()
}

/// The report of a signature by `signer`, under the root and with `cas` as material.
fn under_root(signer: &Certificate, cas: &[Certificate]) -> SignatureReport {
    under_root_with(signer, cas, &[])
}

/// The same with more CRLs than those of the test PKI.
fn under_root_with(signer: &Certificate, cas: &[Certificate], crls: &[Crl]) -> SignatureReport {
    let anchors = [common::certificate("root")];
    let mut material = material(cas.to_vec());
    for crl in crls {
        material.add_crl(crl.clone());
    }
    let context = Context::new(NOW).trust_anchors(&anchors).material(&material);
    report(&sign(signer, Vec::new()), &context)
}

fn verdict(report: &SignatureReport) -> String {
    report.verdict().indication().to_string()
}

/// Asserts that a signature by `signer-rsa` passes through `through`, the positions of the CAs.
fn assert_passes(cas: &[Certificate], crls: &[Crl], through: &[usize]) {
    let signer = common::certificate("signer-rsa");
    let report = under_root_with(&signer, cas, crls);
    let mut kinds = kinds(&report);
    // Two CAs of one name have a CRL each, which only counts for its own certificates.
    kinds.retain(|kind| !matches!(kind, FindingKind::RevocationDataRejected { .. }));
    assert_eq!(kinds, [] as [&FindingKind; 0]);
    assert_eq!(verdict(&report), PASSED);
    let cas = through.iter().map(|at| cas[*at].clone());
    let chain: Vec<_> = [signer].into_iter().chain(cas).chain([common::certificate("root")]).collect();
    assert_eq!(certificates(report.chain()), chain);
}

fn faulty() -> Certificate {
    issue("intermediate", "root", |tbs| set_extensions(tbs, &[no_rev_avail()]))
}

fn weak() -> Certificate {
    issue_with_sha1("intermediate", "root", |_| ())
}

fn weak_signature(certificate: &Certificate) -> FindingKind {
    FindingKind::WeakAlgorithm {
        material: Material::CaCertificateSignature { certificate: certificate.sha256() },
        algorithm: "SHA-1".to_owned(),
        key_size: None,
        end_date: Some(SHA1_END),
    }
}

#[test]
fn a_path_that_passes_is_chosen_before_one_that_fails() {
    let good = common::certificate("intermediate");
    for other in [faulty(), weak()] {
        assert_passes(&[other.clone(), good.clone()], &[], &[1]);
        assert_passes(&[good.clone(), other], &[], &[0]);
    }
}

#[test]
fn a_longer_path_that_passes_is_chosen_before_a_shorter_one_that_fails() {
    let cross = ca_name("cross CA");
    let intermediate = subject("intermediate");
    let crossed = Ca {
        subject: &intermediate,
        key: "intermediate",
        issuer: &cross,
        signed_by: "intermediate",
        path_length: 0,
    };
    let above = Ca {
        subject: &cross,
        key: "intermediate",
        issuer: &subject("root"),
        signed_by: "root",
        path_length: 1,
    };
    let crl = CrlBuilder::named(&cross, "intermediate").sign();
    assert_passes(&[faulty(), crossed.issue(), above.issue()], &[crl], &[1, 2]);
}

#[test]
fn a_ca_reached_by_two_ways_is_tried_with_each() {
    let [r, root] = ["intermediate", "root"].map(subject);
    let [q, x, y] = ["Q", "X", "Y"].map(ca_name);
    let ca = |subject, key, issuer, signed_by, path_length| {
        Ca { subject, key, issuer, signed_by, path_length }.issue()
    };
    let cas = [
        // Three CAs below Y, which allows two.
        ca(&r, "intermediate", &q, "intermediate", 0),
        ca(&q, "intermediate", &x, "intermediate", 1),
        // R changed its key and certified the new one itself, which does not count.
        ca(&r, "intermediate", &r, "root", 0),
        ca(&r, "root", &x, "intermediate", 0),
        ca(&x, "intermediate", &y, "intermediate", 2),
        ca(&y, "intermediate", &root, "root", 2),
    ];
    let crls = [(&r, "root"), (&q, "intermediate"), (&x, "intermediate"), (&y, "intermediate")];
    let crls = crls.map(|(issuer, key)| CrlBuilder::named(issuer, key).sign());
    assert_passes(&cas, &crls, &[2, 3, 4, 5]);
}

#[test]
fn a_weak_algorithm_on_a_ca_is_a_finding_that_names_it() {
    let weak = weak();
    let signer = common::certificate("signer-rsa");
    // It is chosen before a chain with a fault, which more than an end date keeps from passing.
    for cas in [vec![weak.clone()], vec![faulty(), weak.clone()]] {
        let report = under_root(&signer, &cas);
        assert_eq!(kinds(&report), [&weak_signature(&weak)]);
        assert_eq!(verdict(&report), "INDETERMINATE/CRYPTO_CONSTRAINTS_FAILURE_NO_POE");
    }
}

#[test]
fn a_fault_of_the_signer_does_not_stop_the_search_of_a_better_path() {
    let signer = issue("signer-rsa", "intermediate", |tbs| {
        set_extensions(tbs, &[extension("1.2.3.4.5", true, NULL)]);
    });
    let good = common::certificate("intermediate");
    let report = under_root(&signer, &[faulty(), good.clone()]);
    let certificate = signer.sha256();
    let extension = rades::ObjectIdentifier::new_unwrap("1.2.3.4.5");
    let rule = PathRule::CriticalExtension { extension };
    assert_eq!(kinds(&report), [&FindingKind::PathFault { certificate, rule }]);
    assert_eq!(certificates(report.chain())[1], good);
}

#[test]
fn nothing_is_asked_of_an_anchor() {
    let weak_and_faulty = |name, issuer| {
        issue_with_sha1(name, issuer, |tbs| {
            set_extensions(tbs, &[no_rev_avail(), extension("1.2.3.4.5", true, NULL)]);
        })
    };
    let anchors = [weak_and_faulty("root", "root"), weak_and_faulty("signer-rsa", "intermediate")];
    let crls = material([]);
    let context = Context::new(NOW).trust_anchors(&anchors).material(&crls);
    for (signer, cas) in [
        (common::certificate("signer-rsa"), vec![common::certificate("intermediate")]),
        (anchors[1].clone(), Vec::new()),
    ] {
        let report = report(&sign(&signer, cas), &context);
        assert_eq!(kinds(&report), [] as [&FindingKind; 0]);
        assert_eq!(verdict(&report), PASSED);
    }
}

#[test]
fn cas_that_certify_each_other_end_at_the_work_limit() {
    let names: Vec<_> = (0..8).map(|n| ca_name(&format!("mesh {n}"))).collect();
    let r = subject("intermediate");
    let mut cas = vec![faulty()];
    let mut add = |subject, issuer| {
        let (key, signed_by) = ("intermediate", "intermediate");
        cas.push(Ca { subject, key, issuer, signed_by, path_length: 100 }.issue());
    };
    add(&r, &names[0]);
    for subject in &names {
        for issuer in names.iter().filter(|issuer| *issuer != subject) {
            add(subject, issuer);
        }
    }
    let report = under_root(&common::certificate("signer-rsa"), &cas);
    assert_eq!(kinds(&report), [&FindingKind::ChainWorkLimitReached]);
}

#[test]
fn every_format_judges_the_chain() {
    let anchors = [common::certificate("root")];
    let cas = [faulty()];
    let material = material(cas.to_vec());
    let context = Context::new(NOW).trust_anchors(&anchors).material(&material);
    let read = common::read;
    let cades = report(&stamped(&read("cades/bb-attached-rsa-sha256.p7m")), &context);
    let pdf = pades::Document::open(&read("pades/validate-stamp.pdf")).unwrap().validate(&context);
    let xml = xades::Document::open(&read("xades/enveloped-general-xpath.xml")).unwrap().validate(&context);
    let jws = Jws::open(&read("jades/flattened-rs256-other-kid.json")).unwrap().validate(&context);
    let container = Container::open(&read("asic/e-xades-one.asice")).unwrap().validate(&context).unwrap();
    let FileReport::Xades(container) = container.files()[0].report() else {
        panic!("an XML signature file expected")
    };
    let certificate = cas[0].sha256();
    let rule = PathRule::NoRevAvailInCa;
    let fault = FindingKind::PathFault { certificate, rule };
    let has_fault = |findings: &[Finding]| findings.iter().any(|f| *f.kind() == fault);
    assert!(has_fault(cades.findings()) && has_fault(cades.signature_time_stamps()[0].findings()));
    assert!(has_fault(pdf.document_time_stamps()[0].1.findings()));
    for signatures in [xml.signatures(), jws.signatures(), container.signatures()] {
        assert!(has_fault(signatures[0].findings()));
    }
}
