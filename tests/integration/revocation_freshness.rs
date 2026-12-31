//! How old revocation data may be, whether who issued it is still valid, and who needs none.

use crate::chain::{certificates, report, sign, stamped};
use crate::common;
use crate::crl_status::judged;

use std::time::Duration;

use common::cms::tlv;
use common::crl::CrlBuilder;
use common::issue::{VALIDITY, extension, issue, set_extensions};
use rades::validation::{Context, Finding, FindingKind, PathRule, SignatureReport, ValidationMaterial};
use rades::{Certificate, Crl, RevocationReason};

/// 2026-12-31T00:00:00Z, when every signature is judged.
const NOW: Duration = Duration::from_secs(1_798_675_200);
const AT_NOW: &str = "20261231000000Z";
const AFTER_NOW: &str = "20261231000001Z";
/// 2026-12-20T00:00:00Z, as a `GeneralizedTime` and as [`DECEMBER_20`].
const REVOKED: &str = "20261220000000Z";
const DECEMBER_20: Duration = Duration::from_secs(1_797_724_800);
const PASSED: &str = "TOTAL-PASSED";
const TRY_LATER: &str = "INDETERMINATE/TRY_LATER";
const GENERAL_FAILURE: &str = "INDETERMINATE/CERTIFICATE_CHAIN_GENERAL_FAILURE";
const NOT_REVOKED: &str = "INDETERMINATE/OUT_OF_BOUNDS_NOT_REVOKED";
const ISSUER_OUT_OF_BOUNDS: &str = "INDETERMINATE/REVOCATION_OUT_OF_BOUNDS_NO_POE";
const KEY_COMPROMISE: Option<u8> = Some(1);
const CERTIFICATE_HOLD: Option<u8> = Some(6);

const NO_REV_AVAIL: &str = "2.5.29.56";
const VALASSURED_ST_CERTS: &str = "0.4.0.194121.2.1";
const OCSP_NOCHECK: &str = "1.3.6.1.5.5.7.48.1.5";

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

fn kinds(findings: &[Finding]) -> Vec<FindingKind> {
    findings.iter().map(|finding| finding.kind().clone()).collect()
}

fn verdict(report: &SignatureReport) -> String {
    report.verdict().indication().to_string()
}

fn assert_found(crls: &[Crl], found: &[FindingKind], indication: &str) {
    let report = judged(&signer(), &ca(), crls);
    assert_eq!(kinds(report.findings()), found);
    assert_eq!(verdict(&report), indication);
}

fn not_fresh(certificate: &Certificate, crl: &Crl, next_update: Option<Duration>) -> FindingKind {
    let (certificate, data) = (certificate.sha256(), crl.sha256());
    FindingKind::RevocationDataNotFresh { certificate, data, next_update }
}

fn revoked(certificate: &Certificate, reason: RevocationReason) -> FindingKind {
    let certificate = certificate.sha256();
    FindingKind::CertificateRevoked { certificate, time: DECEMBER_20, reason: Some(reason) }
}

#[test]
fn a_crl_is_fresh_until_its_next_update() {
    let (stale, fresh) = (Some(AT_NOW), Some(AFTER_NOW));
    let crl = of_ca().next_update(stale).sign();
    let found = [not_fresh(&signer(), &crl, Some(NOW))];
    assert_found(&[of_root().sign(), crl], &found, TRY_LATER);
    assert_found(&[of_root().sign(), of_ca().next_update(fresh).sign()], &[], PASSED);

    let root = of_root().next_update(stale).sign();
    let found = [not_fresh(&ca(), &root, Some(NOW))];
    assert_found(&[root, of_ca().sign()], &found, TRY_LATER);
}

#[test]
fn a_crl_without_a_next_update_is_fresh_for_24_hours() {
    let undated = |time| of_ca().issued(time).next_update(None).sign();
    let crl = undated("20261230000000Z");
    let found = [not_fresh(&signer(), &crl, None)];
    assert_found(&[of_root().sign(), crl], &found, TRY_LATER);
    assert_found(&[of_root().sign(), undated("20261230000001Z")], &[], PASSED);
}

#[test]
fn a_crl_that_revokes_counts_however_old_it_is() {
    let stale = |crl: CrlBuilder<'static>, certificate: &Certificate, reason| {
        let crl = crl.issued(REVOKED).next_update(Some(AT_NOW));
        crl.revoking(certificate, REVOKED, reason).sign()
    };
    let crl = stale(of_ca(), &signer(), KEY_COMPROMISE);
    let found = [revoked(&signer(), RevocationReason::KeyCompromise)];
    assert_found(&[of_root().sign(), crl], &found, "INDETERMINATE/REVOKED_NO_POE");

    for (code, reason) in [
        (KEY_COMPROMISE, RevocationReason::KeyCompromise),
        (CERTIFICATE_HOLD, RevocationReason::CertificateHold),
    ] {
        let root = stale(of_root(), &ca(), code);
        let found = [revoked(&ca(), reason)];
        assert_found(&[root, of_ca().sign()], &found, "INDETERMINATE/REVOKED_CA_NO_POE");
    }

    // Newer data may say that the hold was lifted.
    let crl = stale(of_ca(), &signer(), CERTIFICATE_HOLD);
    let certificate = signer().sha256();
    let on_hold = FindingKind::CertificateOnHold { certificate, since: DECEMBER_20 };
    let found = [not_fresh(&signer(), &crl, Some(NOW)), on_hold];
    assert_found(&[of_root().sign(), crl], &found, TRY_LATER);
}

#[test]
fn a_revoked_signer_is_not_hidden_by_old_data_about_its_ca() {
    let root = of_root().next_update(Some(AT_NOW)).sign();
    let crl = of_ca().revoking(&signer(), REVOKED, KEY_COMPROMISE).sign();
    let revoked = revoked(&signer(), RevocationReason::KeyCompromise);
    let found = [revoked, not_fresh(&ca(), &root, Some(NOW))];
    assert_found(&[root, crl], &found, "INDETERMINATE/REVOKED_NO_POE");
}

#[test]
fn the_latest_crl_decides_even_if_only_an_older_one_is_fresh() {
    let older = of_ca().sign();
    let latest = of_ca().issued(REVOKED).next_update(Some(AT_NOW)).sign();
    let found = [not_fresh(&signer(), &latest, Some(NOW))];
    for crls in [[&older, &latest], [&latest, &older]] {
        let crls = crls.map(Clone::clone);
        assert_found(&[&crls[..], &[of_root().sign()]].concat(), &found, TRY_LATER);
    }
    // Of two as late, the one that is fresh for longer.
    let as_late = of_ca().next_update(Some(AT_NOW)).sign();
    for crls in [[&older, &as_late], [&as_late, &older]] {
        let crls = crls.map(Clone::clone);
        assert_found(&[&crls[..], &[of_root().sign()]].concat(), &[], PASSED);
    }
}

#[test]
fn another_path_is_tried_when_the_data_of_a_ca_is_not_fresh() {
    let anchors = [common::certificate("root")];
    let exempt = with("intermediate", "root", VALASSURED_ST_CERTS);
    for cas in [[ca(), exempt.clone()], [exempt.clone(), ca()]] {
        let mut material = ValidationMaterial::new();
        for ca in cas {
            material.add_certificate(ca);
        }
        material.add_crl(of_root().next_update(Some(AT_NOW)).sign());
        material.add_crl(of_ca().sign());
        let context = Context::new(NOW).trust_anchors(&anchors).material(&material);
        let report = report(&sign(&signer(), Vec::new()), &context);
        assert_eq!(verdict(&report), PASSED);
        assert_eq!(certificates(report.chain())[1], exempt);
    }
}

#[test]
fn the_data_about_a_tsa_has_to_be_fresh_too() {
    let anchors = [common::certificate("root")];
    let mut material = ValidationMaterial::new();
    let crl = of_ca().next_update(Some(AT_NOW)).sign();
    material.add_crl(of_root().sign());
    material.add_crl(crl.clone());
    let context = Context::new(NOW).trust_anchors(&anchors).material(&material);
    let report = report(&stamped(&sign(&signer(), vec![ca()])), &context);
    let stamp = &report.signature_time_stamps()[0];
    let found = [not_fresh(&common::certificate("tsa"), &crl, Some(NOW))];
    assert_eq!(kinds(stamp.findings()), found);
    assert_eq!(stamp.verdict().indication().to_string(), TRY_LATER);
}

/// The intermediate CA with a validity that ended on 2026-12-20.
fn expired_ca() -> Certificate {
    issue("intermediate", "root", |tbs| {
        let validity = [tlv(0x17, b"261021114038Z"), tlv(0x17, b"261220000000Z")];
        tbs[VALIDITY] = tlv(0x30, &validity.concat());
    })
}

#[test]
fn a_crl_whose_issuer_has_expired_since_has_its_own_verdict() {
    let ca = expired_ca();
    let (root, crl) = (of_root().sign(), of_ca().sign());
    let report = judged(&signer(), &ca, &[root, crl.clone()]);
    let certificate = ca.sha256();
    let fault = FindingKind::PathFault { certificate, rule: PathRule::CaValidity };
    let outside = FindingKind::RevocationIssuerOutsideValidity {
        certificate: signer().sha256(),
        data: crl.sha256(),
        issuer: ca.sha256(),
    };
    assert_eq!(kinds(report.findings()), [fault.clone(), outside.clone()]);
    assert_eq!(kinds(report.verdict().causes()), [outside, fault]);
    assert_eq!(verdict(&report), ISSUER_OUT_OF_BOUNDS);

    // Issued after the CA expired, it does not count.
    let late = of_ca().issued("20261220000001Z").sign();
    let report = judged(&signer(), &ca, &[of_root().sign(), late]);
    assert_eq!(verdict(&report), GENERAL_FAILURE);
}

#[test]
fn nothing_is_asked_of_the_validity_of_a_trust_anchor_that_issued_a_crl() {
    let anchors = [expired_ca()];
    let mut material = ValidationMaterial::new();
    material.add_crl(of_ca().sign());
    let context = Context::new(NOW).trust_anchors(&anchors).material(&material);
    let report = report(&sign(&signer(), Vec::new()), &context);
    assert_eq!(kinds(report.findings()), []);
    assert_eq!(verdict(&report), PASSED);
}

/// The certificate `name` that `issuer` issued with an extension of this identifier.
fn with(name: &str, issuer: &str, id: &str) -> Certificate {
    let extension = extension(id, false, b"\x05\x00");
    issue(name, issuer, |tbs| set_extensions(tbs, &[extension]))
}

#[test]
fn a_certificate_with_an_extension_that_says_so_needs_no_revocation_data() {
    for id in [NO_REV_AVAIL, VALASSURED_ST_CERTS] {
        let signer = with("signer-rsa", "intermediate", id);
        let report = judged(&signer, &ca(), &[of_root().sign()]);
        assert_eq!(kinds(report.findings()), [], "{id}");
        assert_eq!(verdict(&report), PASSED);
        assert_eq!(report.chain().unwrap().revocation_data().flatten().count(), 1);
    }
}

#[test]
fn ocsp_nocheck_exempts_neither_a_signer_nor_a_ca() {
    let missing = |certificate: &Certificate| {
        let certificate = certificate.sha256();
        FindingKind::RevocationDataMissing { certificate }
    };
    let signer = with("signer-rsa", "intermediate", OCSP_NOCHECK);
    let ca = with("intermediate", "root", OCSP_NOCHECK);
    let report = judged(&signer, &ca, &[]);
    assert_eq!(kinds(report.findings()), [missing(&signer), missing(&ca)]);
    assert_eq!(verdict(&report), GENERAL_FAILURE);
}

#[test]
fn an_exempt_certificate_that_expired_is_known_not_to_be_revoked() {
    let extension = extension(VALASSURED_ST_CERTS, false, b"\x05\x00");
    let signer = issue("signer-rsa", "intermediate", |tbs| {
        let validity = [tlv(0x17, b"261021114038Z"), tlv(0x17, b"261220000000Z")];
        tbs[VALIDITY] = tlv(0x30, &validity.concat());
        set_extensions(tbs, &[extension]);
    });
    let report = judged(&signer, &ca(), &[of_root().sign()]);
    assert_eq!(kinds(report.findings()), [FindingKind::OutsideCertificateValidity]);
    assert_eq!(verdict(&report), NOT_REVOKED);
}
