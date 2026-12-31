//! What the CRLs of the material say of each certificate of a chain (RFC 5280, section 6.3).

use crate::chain::{certificates, report, sign, stamped};
use crate::common;

use std::time::Duration;

use common::cms::tlv;
use common::crl::CrlBuilder;
use common::issue::{ISSUER, SUBJECT, UTF8, VALIDITY, issue, name};
use rades::validation::{
    Context, Finding, FindingKind, Material, RevocationData, RevocationDataFault, SignatureReport,
    ValidationMaterial,
};
use rades::{Certificate, Crl, RevocationReason};

/// 2026-12-31T00:00:00Z.
const NOW: Duration = Duration::from_secs(1_798_675_200);
/// 2026-12-20T00:00:00Z, as a `GeneralizedTime` and as [`DECEMBER_20`].
const REVOKED: &str = "20261220000000Z";
const DECEMBER_20: Duration = Duration::from_secs(1_797_724_800);
const PASSED: &str = "TOTAL-PASSED";
const GENERAL_FAILURE: &str = "INDETERMINATE/CERTIFICATE_CHAIN_GENERAL_FAILURE";
const KEY_COMPROMISE: Option<u8> = Some(1);
const CERTIFICATE_HOLD: Option<u8> = Some(6);

/// With no CRL.
fn material(certificates: impl IntoIterator<Item = Certificate>) -> ValidationMaterial {
    let mut material = ValidationMaterial::new();
    for certificate in certificates {
        material.add_certificate(certificate);
    }
    material
}

/// The report of a signature of `signer`, under the root through `ca`.
pub(crate) fn judged(signer: &Certificate, ca: &Certificate, crls: &[Crl]) -> SignatureReport {
    let anchors = [common::certificate("root")];
    let mut material = material([ca.clone()]);
    for crl in crls {
        material.add_crl(crl.clone());
    }
    let context = Context::new(NOW).trust_anchors(&anchors).material(&material);
    report(&sign(signer, Vec::new()), &context)
}

fn signer() -> Certificate {
    common::certificate("signer-rsa")
}

fn ca() -> Certificate {
    common::certificate("intermediate")
}

/// That of the root, which revokes nothing.
fn root_crl() -> Crl {
    CrlBuilder::of("root").sign()
}

fn kinds(findings: &[Finding]) -> Vec<FindingKind> {
    findings.iter().map(|finding| finding.kind().clone()).collect()
}

fn verdict(report: &SignatureReport) -> String {
    report.verdict().indication().to_string()
}

/// Asserts the findings of a signature of the test signer, all of them causes, and its verdict.
fn assert_found(crls: &[Crl], found: &[FindingKind], indication: &str) {
    let report = judged(&signer(), &ca(), crls);
    assert_eq!(kinds(report.findings()), found);
    assert_eq!(verdict(&report), indication);
    assert_eq!(kinds(report.verdict().causes()).len(), found.len());
}

fn missing(certificate: &Certificate) -> FindingKind {
    let certificate = certificate.sha256();
    FindingKind::RevocationDataMissing { certificate }
}

pub(crate) fn rejected(certificate: &Certificate, crl: &Crl, fault: RevocationDataFault) -> FindingKind {
    let (certificate, data) = (certificate.sha256(), crl.sha256());
    FindingKind::RevocationDataRejected { certificate, data, fault }
}

fn revoked(certificate: &Certificate, reason: Option<RevocationReason>) -> FindingKind {
    let (certificate, time) = (certificate.sha256(), DECEMBER_20);
    FindingKind::CertificateRevoked { certificate, time, reason }
}

#[test]
fn a_certificate_of_the_chain_without_a_crl_is_a_finding() {
    let of_ca = CrlBuilder::of("intermediate").sign();
    let both = [missing(&signer()), missing(&ca())];
    assert_found(&[], &both, GENERAL_FAILURE);
    assert_found(std::slice::from_ref(&of_ca), &[missing(&ca())], GENERAL_FAILURE);
    assert_found(&[root_crl()], &[missing(&signer())], GENERAL_FAILURE);
    assert_found(&[root_crl(), of_ca], &[], PASSED);
}

#[test]
fn a_revoked_certificate_reports_its_time_and_reason() {
    let of_ca = CrlBuilder::of("intermediate");
    for (code, reason) in [(KEY_COMPROMISE, Some(RevocationReason::KeyCompromise)), (None, None)] {
        let crl = of_ca.clone().revoking(&signer(), REVOKED, code).sign();
        let found = [revoked(&signer(), reason)];
        assert_found(&[root_crl(), crl], &found, "INDETERMINATE/REVOKED_NO_POE");
    }
    let root = CrlBuilder::of("root").revoking(&ca(), REVOKED, KEY_COMPROMISE).sign();
    let found = [revoked(&ca(), Some(RevocationReason::KeyCompromise))];
    let good = of_ca.sign();
    assert_found(&[root.clone(), good], &found, "INDETERMINATE/REVOKED_CA_NO_POE");
    // What is missing leaves it known to be revoked.
    let found = [missing(&signer()), found[0].clone()];
    assert_found(&[root], &found, "INDETERMINATE/REVOKED_CA_NO_POE");
}

#[test]
fn a_revocation_later_than_the_time_judged_does_not_count() {
    let crl = CrlBuilder::of("intermediate").revoking(&signer(), "20261231000001Z", KEY_COMPROMISE);
    assert_found(&[root_crl(), crl.sign()], &[], PASSED);
    let crl = CrlBuilder::of("intermediate").revoking(&signer(), "20261231000000Z", KEY_COMPROMISE);
    let report = judged(&signer(), &ca(), &[root_crl(), crl.sign()]);
    assert_eq!(verdict(&report), "INDETERMINATE/REVOKED_NO_POE");
}

#[test]
fn a_signer_on_hold_is_told_apart_and_a_ca_on_hold_is_revoked() {
    let crl = CrlBuilder::of("intermediate").revoking(&signer(), REVOKED, CERTIFICATE_HOLD).sign();
    let certificate = signer().sha256();
    let on_hold = FindingKind::CertificateOnHold { certificate, since: DECEMBER_20 };
    assert_found(&[root_crl(), crl], &[on_hold], "INDETERMINATE/TRY_LATER");

    let root = CrlBuilder::of("root").revoking(&ca(), REVOKED, CERTIFICATE_HOLD).sign();
    let found = [revoked(&ca(), Some(RevocationReason::CertificateHold))];
    let of_ca = CrlBuilder::of("intermediate").sign();
    assert_found(&[root, of_ca], &found, "INDETERMINATE/REVOKED_CA_NO_POE");
}

#[test]
fn of_several_acceptable_crls_the_latest_decides() {
    let good = CrlBuilder::of("intermediate");
    let bad = good.clone().revoking(&signer(), "20261101000000Z", KEY_COMPROMISE);
    let decided = |crls: [Crl; 2]| {
        let [first, second] = crls;
        let report = judged(&signer(), &ca(), &[root_crl(), first, second]);
        verdict(&report)
    };
    let later = "20261220000000Z";
    for (old, new, expected) in [
        (&good, &bad, "INDETERMINATE/REVOKED_NO_POE"),
        (&bad, &good, PASSED),
    ] {
        let (old, new) = (old.sign(), new.clone().issued(later).sign());
        assert_eq!(decided([old.clone(), new.clone()]), expected);
        assert_eq!(decided([new, old]), expected);
    }
    // One that is as late and revokes is not hidden by the other.
    assert_eq!(decided([good.sign(), bad.sign()]), "INDETERMINATE/REVOKED_NO_POE");
    assert_eq!(decided([bad.sign(), good.sign()]), "INDETERMINATE/REVOKED_NO_POE");
}

#[test]
fn the_latest_crl_does_not_decide_if_it_is_rejected() {
    let good = CrlBuilder::of("intermediate").sign();
    let forged = CrlBuilder::named(&subject(&ca()), "root")
        .issued("20261220000000Z")
        .revoking(&signer(), REVOKED, KEY_COMPROMISE)
        .sign();
    let report = judged(&signer(), &ca(), &[forged.clone(), good.clone(), root_crl()]);
    let informs = rejected(&signer(), &forged, RevocationDataFault::Signature);
    assert_eq!(kinds(report.findings()), [informs]);
    assert_eq!(verdict(&report), PASSED);
    let data: Vec<_> = report.chain().unwrap().revocation_data().collect();
    let used = [good, root_crl()];
    let used = used.iter().map(|crl| Some(RevocationData::Crl(crl)));
    assert_eq!(data, used.chain([None]).collect::<Vec<_>>());
}

fn subject(certificate: &Certificate) -> Vec<u8> {
    let common_name = certificate.subject();
    let common_name = common_name.strip_prefix("CN=").unwrap().split(',').next().unwrap();
    name(UTF8, "rades test", common_name)
}

#[test]
fn a_crl_unrelated_to_the_chain_is_ignored() {
    let other = name(UTF8, "rades test", "another CA");
    let unrelated = CrlBuilder::named(&other, "intermediate").revoking(&signer(), REVOKED, None);
    let of_ca = CrlBuilder::of("intermediate").sign();
    assert_found(&[root_crl(), unrelated.sign(), of_ca], &[], PASSED);
    assert_found(&[root_crl(), unrelated.sign()], &[missing(&signer())], GENERAL_FAILURE);
}

#[test]
fn a_certificate_never_proves_its_own_status() {
    // A CA that changed its key and certified the new one itself, both with one name.
    let own = subject(&ca());
    let old = issue("root", "root", |tbs| {
        tbs[SUBJECT] = own.clone();
        tbs[ISSUER] = own.clone();
    });
    let new = issue("intermediate", "root", |tbs| tbs[ISSUER] = own.clone());
    let anchors = [old];
    let validated = |crls: &[&Crl]| {
        let mut material = material([new.clone()]);
        for crl in crls {
            material.add_crl((*crl).clone());
        }
        let context = Context::new(NOW).trust_anchors(&anchors).material(&material);
        report(&sign(&signer(), Vec::new()), &context)
    };
    let by_new = CrlBuilder::named(&own, "intermediate").sign();
    let by_old = CrlBuilder::named(&own, "root").sign();

    let alone = validated(&[&by_new]);
    let of_new = rejected(&new, &by_new, RevocationDataFault::Signature);
    assert_eq!(kinds(alone.findings()), [of_new.clone(), missing(&new)]);
    assert_eq!(verdict(&alone), GENERAL_FAILURE);

    let both = validated(&[&by_new, &by_old]);
    let of_signer = rejected(&signer(), &by_old, RevocationDataFault::Signature);
    assert_eq!(kinds(both.findings()), [of_signer, of_new]);
    assert_eq!(verdict(&both), PASSED);
}

/// The test signer with a validity that ended on 2026-12-10.
fn expired() -> Certificate {
    issue("signer-rsa", "intermediate", |tbs| {
        let validity = [tlv(0x17, b"261021114038Z"), tlv(0x17, b"261210000000Z")];
        tbs[VALIDITY] = tlv(0x30, &validity.concat());
    })
}

#[test]
fn an_expired_certificate_is_known_not_to_be_revoked_only_with_data_that_counts() {
    let of_ca = CrlBuilder::of("intermediate");
    let before = of_ca.clone().issued("20261210000000Z").sign();
    let keeping = of_ca.clone().keeping_expired_since("20261210000000Z").sign();
    for crl in [before, keeping] {
        let report = judged(&expired(), &ca(), &[root_crl(), crl]);
        let outside = FindingKind::OutsideCertificateValidity;
        assert_eq!(kinds(report.verdict().causes()), [outside]);
        assert_eq!(verdict(&report), "INDETERMINATE/OUT_OF_BOUNDS_NOT_REVOKED");
    }
    let after = of_ca.clone().sign();
    let keeping_later = of_ca.clone().keeping_expired_since("20261210000001Z").sign();
    for crl in [after, keeping_later] {
        let report = judged(&expired(), &ca(), &[root_crl(), crl.clone()]);
        let found = kinds(report.findings());
        assert!(found.contains(&rejected(&expired(), &crl, RevocationDataFault::CertificateExpired)));
        assert!(found.contains(&missing(&expired())));
        assert_eq!(verdict(&report), GENERAL_FAILURE);
    }
    let revoking = of_ca.issued("20261205000000Z").revoking(&expired(), "20261202000000Z", None);
    let report = judged(&expired(), &ca(), &[root_crl(), revoking.sign()]);
    assert_eq!(verdict(&report), "INDETERMINATE/REVOKED_NO_POE");
}

#[test]
fn an_expired_certificate_without_revocation_data_is_out_of_bounds_with_no_proof() {
    let anchors = [expired()];
    let context = Context::new(NOW).trust_anchors(&anchors);
    let report = report(&sign(&expired(), Vec::new()), &context);
    assert_eq!(verdict(&report), "INDETERMINATE/OUT_OF_BOUNDS_NO_POE");
    assert_eq!(certificates(report.chain()), anchors);
}

#[test]
fn a_weak_algorithm_on_the_crl_that_decides_is_a_finding() {
    let crl = CrlBuilder::of("intermediate").sign_with_sha1();
    let report = judged(&signer(), &ca(), &[root_crl(), crl.clone()]);
    let [FindingKind::WeakAlgorithm { material, algorithm, .. }] = &kinds(report.findings())[..] else {
        panic!("{:?}", report.findings())
    };
    assert_eq!(*material, Material::RevocationDataSignature { data: crl.sha256() });
    assert_eq!(algorithm, "SHA-1");
    assert_eq!(verdict(&report), "INDETERMINATE/CRYPTO_CONSTRAINTS_FAILURE_NO_POE");
}

#[test]
fn the_certificate_of_a_tsa_needs_a_crl_too() {
    let anchors = [common::certificate("root")];
    let tsa = common::certificate("tsa");
    let signature = stamped(&sign(&signer(), vec![ca()]));
    let of_ca = CrlBuilder::of("intermediate").revoking(&tsa, REVOKED, KEY_COMPROMISE).sign();
    let mut material = material([]);
    for crl in [root_crl(), of_ca] {
        material.add_crl(crl);
    }
    let context = Context::new(NOW).trust_anchors(&anchors).material(&material);
    let report = report(&signature, &context);
    let stamp = &report.signature_time_stamps()[0];
    let found = [revoked(&tsa, Some(RevocationReason::KeyCompromise))];
    assert_eq!(kinds(stamp.findings()), found);
    assert_eq!(stamp.verdict().indication().to_string(), "INDETERMINATE/REVOKED_NO_POE");
    assert_eq!(stamp.chain().unwrap().revocation_data().flatten().count(), 2);
    assert_eq!(verdict(&report), PASSED);
}

#[test]
fn another_path_is_tried_when_a_ca_is_revoked_or_its_status_is_not_known() {
    let anchors = [common::certificate("root")];
    let other = issue("intermediate", "root", |tbs| tbs[common::issue::SERIAL] = tlv(0x02, &[7]));
    let root = CrlBuilder::of("root").revoking(&ca(), REVOKED, KEY_COMPROMISE).sign();
    let through = |cas: [&Certificate; 2], crls: &[&Crl]| {
        let mut material = material(cas.map(Clone::clone));
        for crl in crls {
            material.add_crl((*crl).clone());
        }
        let context = Context::new(NOW).trust_anchors(&anchors).material(&material);
        let report = report(&sign(&signer(), Vec::new()), &context);
        (certificates(report.chain()).remove(1), verdict(&report))
    };
    let of_ca = CrlBuilder::of("intermediate").sign();
    for cas in [[&ca(), &other], [&other, &ca()]] {
        let passed = (other.clone(), PASSED.to_owned());
        assert_eq!(through(cas, &[&root, &of_ca]), passed);
        // Nor does what is missing of the signer lead through the one that is revoked.
        let unknown = (other.clone(), GENERAL_FAILURE.to_owned());
        assert_eq!(through(cas, &[&root]), unknown);
    }
}
