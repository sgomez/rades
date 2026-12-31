//! What the OCSP responses of the material say of each certificate of a chain (RFC 6960).

use crate::chain::{report, sign};
use crate::common;

use std::time::Duration;

use common::cms::tlv;
use common::crl::CrlBuilder;
use common::issue::{SERIAL, VALIDITY, extension, issue_der};
use common::ocsp::OcspBuilder;
use rades::ocsp::OcspResponse;
use rades::validation::{
    Context, Finding, FindingKind, Material, RevocationData, RevocationDataFault, SignatureReport,
    ValidationMaterial,
};
use rades::{Certificate, Crl, RevocationReason};

/// 2026-12-31T00:00:00Z, when every signature is judged.
const NOW: Duration = Duration::from_secs(1_798_675_200);
/// 2026-12-20T00:00:00Z, as a `GeneralizedTime` and as [`DECEMBER_20`].
pub(crate) const REVOKED: &str = "20261220000000Z";
pub(crate) const DECEMBER_20: Duration = Duration::from_secs(1_797_724_800);
pub(crate) const JUST_BEFORE: Duration = Duration::from_secs(DECEMBER_20.as_secs() - 1);
pub(crate) const PASSED: &str = "TOTAL-PASSED";
pub(crate) const REVOKED_NO_POE: &str = "INDETERMINATE/REVOKED_NO_POE";
pub(crate) const TRY_LATER: &str = "INDETERMINATE/TRY_LATER";
pub(crate) const GENERAL_FAILURE: &str = "INDETERMINATE/CERTIFICATE_CHAIN_GENERAL_FAILURE";
pub(crate) const KEY_COMPROMISE: u8 = 1;
const CERTIFICATE_HOLD: u8 = 6;

/// The report of a signature of the DER `signer`, under the root through the intermediate CA, whose
/// CRL is good.
pub(crate) fn judged(
    signer: &[u8],
    given: &[&[u8]],
    crls: &[Crl],
    responses: &[OcspResponse],
) -> SignatureReport {
    let anchors = [common::certificate("root")];
    let mut material = ValidationMaterial::new();
    material.add_certificate(common::certificate("intermediate"));
    for der in given {
        material.add_certificate(certificate(der));
    }
    material.add_crl(CrlBuilder::of("root").sign());
    for crl in crls {
        material.add_crl(crl.clone());
    }
    for response in responses {
        material.add_ocsp_response(response.clone());
    }
    let context = Context::new(NOW).trust_anchors(&anchors).material(&material);
    report(&sign(&certificate(signer), Vec::new()), &context)
}

pub(crate) fn certificate(der: &[u8]) -> Certificate {
    Certificate::from_der(der).unwrap()
}

pub(crate) fn signer() -> Vec<u8> {
    common::certificate_der("signer-rsa")
}

/// One of the CA about the test signer.
fn of_ca() -> OcspBuilder {
    OcspBuilder::of("intermediate", &signer())
}

pub(crate) fn kinds(findings: &[Finding]) -> Vec<FindingKind> {
    findings.iter().map(|finding| finding.kind().clone()).collect()
}

pub(crate) fn verdict(report: &SignatureReport) -> String {
    report.verdict().indication().to_string()
}

pub(crate) fn rejected(der: &[u8], response: &OcspResponse, fault: RevocationDataFault) -> FindingKind {
    let (certificate, data) = (certificate(der).sha256(), response.sha256());
    FindingKind::RevocationDataRejected { certificate, data, fault }
}

pub(crate) fn missing(der: &[u8]) -> FindingKind {
    let certificate = certificate(der).sha256();
    FindingKind::RevocationDataMissing { certificate }
}

/// The verdict of a signature that the caller knows to have existed at `time`.
pub(crate) fn verdict_at(given: &[&[u8]], responses: &[OcspResponse], time: Duration) -> String {
    let anchors = [common::certificate("root")];
    let mut material = ValidationMaterial::new();
    material.add_certificate(common::certificate("intermediate"));
    for der in given {
        material.add_certificate(certificate(der));
    }
    material.add_crl(CrlBuilder::of("root").sign());
    for response in responses {
        material.add_ocsp_response(response.clone());
    }
    let context = Context::new(NOW).trust_anchors(&anchors).material(&material);
    let signature = sign(&certificate(&signer()), Vec::new());
    verdict(&report(&signature, &context.existed_at(time)))
}

fn assert_found(response: &OcspResponse, found: &[FindingKind], indication: &str) {
    let report = judged(&signer(), &[], &[], std::slice::from_ref(response));
    assert_eq!(kinds(report.findings()), found);
    assert_eq!(verdict(&report), indication);
}

#[test]
fn a_response_of_the_ca_proves_that_a_certificate_is_not_revoked() {
    for response in [of_ca(), of_ca().by_key(), of_ca().with_sha256_id()] {
        let response = response.sign();
        assert_found(&response, &[], PASSED);
        let report = judged(&signer(), &[], &[], std::slice::from_ref(&response));
        let mut data = report.chain().unwrap().revocation_data();
        assert_eq!(data.next(), Some(Some(RevocationData::Ocsp(&response))));
    }
}

#[test]
fn a_response_about_a_ca_counts_too() {
    let anchors = [common::certificate("root")];
    let intermediate = common::certificate_der("intermediate");
    let mut material = ValidationMaterial::new();
    material.add_ocsp_response(OcspBuilder::of("root", &intermediate).sign());
    material.add_ocsp_response(of_ca().sign());
    let context = Context::new(NOW).trust_anchors(&anchors).material(&material);
    let signature = sign(&certificate(&signer()), vec![certificate(&intermediate)]);
    assert_eq!(verdict(&report(&signature, &context)), PASSED);

    let revoking = OcspBuilder::of("root", &intermediate).revoking(REVOKED, KEY_COMPROMISE);
    let mut material = ValidationMaterial::new();
    material.add_ocsp_response(revoking.sign());
    material.add_ocsp_response(of_ca().sign());
    let context = Context::new(NOW).trust_anchors(&anchors).material(&material);
    let report = report(&signature, &context);
    assert_eq!(verdict(&report), "INDETERMINATE/REVOKED_CA_NO_POE");
}

#[test]
fn a_revoked_certificate_reports_its_time_and_reason() {
    let certificate = certificate(&signer()).sha256();
    let revoked = FindingKind::CertificateRevoked {
        certificate,
        time: DECEMBER_20,
        reason: Some(RevocationReason::KeyCompromise),
    };
    let response = of_ca().revoking(REVOKED, KEY_COMPROMISE);
    assert_found(&response.sign(), &[revoked], REVOKED_NO_POE);
    let on_hold = FindingKind::CertificateOnHold { certificate, since: DECEMBER_20 };
    let response = of_ca().revoking(REVOKED, CERTIFICATE_HOLD);
    assert_found(&response.sign(), &[on_hold], TRY_LATER);
    // After the time judged.
    let response = of_ca().revoking("20261231000001Z", KEY_COMPROMISE);
    assert_found(&response.sign(), &[], PASSED);
}

#[test]
fn a_response_that_does_not_know_the_certificate_is_rejected() {
    let response = of_ca().unknown().sign();
    let fault = RevocationDataFault::UnknownStatus;
    let found = [rejected(&signer(), &response, fault), missing(&signer())];
    assert_found(&response, &found, GENERAL_FAILURE);
}

#[test]
fn a_response_about_another_certificate_is_ignored() {
    let other = OcspBuilder::of("intermediate", &common::certificate_der("signer-ecdsa")).sign();
    assert_found(&other, &[missing(&signer())], GENERAL_FAILURE);
    // Of the same serial number and another CA.
    let other = OcspBuilder::of("root", &signer()).sign();
    assert_found(&other, &[missing(&signer())], GENERAL_FAILURE);
}

#[test]
fn a_response_is_fresh_until_its_next_update() {
    let until = |time| of_ca().next_update(Some(time)).sign();
    let stale = until("20261231000000Z");
    let not_fresh = FindingKind::RevocationDataNotFresh {
        certificate: certificate(&signer()).sha256(),
        data: stale.sha256(),
        next_update: Some(NOW),
    };
    assert_found(&stale, &[not_fresh], TRY_LATER);
    assert_found(&until("20261231000001Z"), &[], PASSED);
}

#[test]
fn a_response_fresh_at_the_best_signature_time_goes_on() {
    let response = of_ca().next_update(Some(REVOKED)).sign();
    assert_eq!(verdict_at(&[], std::slice::from_ref(&response), JUST_BEFORE), PASSED);
    assert_eq!(verdict_at(&[], std::slice::from_ref(&response), DECEMBER_20), TRY_LATER);
}

#[test]
fn a_response_with_an_unknown_critical_extension_is_rejected() {
    let id = "1.2.3.4";
    let response = of_ca().with(extension(id, true, b"\x05\x00")).sign();
    let extension = rades::ObjectIdentifier::new_unwrap(id);
    let fault = RevocationDataFault::CriticalExtension { extension };
    let found = [rejected(&signer(), &response, fault), missing(&signer())];
    assert_found(&response, &found, GENERAL_FAILURE);
}

#[test]
fn a_response_altered_or_issued_outside_the_validity_of_its_ca_is_rejected() {
    let mut der = of_ca().sign().as_bytes().to_vec();
    *der.last_mut().unwrap() ^= 1;
    let altered = OcspResponse::from_der(&der).unwrap();
    let early = of_ca().issued("20261001000000Z").sign();
    for (response, fault) in [
        (altered, RevocationDataFault::Signature),
        (early, RevocationDataFault::IssuerValidity),
    ] {
        let found = [rejected(&signer(), &response, fault), missing(&signer())];
        assert_found(&response, &found, GENERAL_FAILURE);
    }
}

/// The test signer with a validity that ended on 2026-12-10.
fn expired() -> Vec<u8> {
    issue_der("signer-rsa", "intermediate", |tbs| {
        let validity = [tlv(0x17, b"261021114038Z"), tlv(0x17, b"261210000000Z")];
        tbs[VALIDITY] = tlv(0x30, &validity.concat());
    })
}

#[test]
fn an_archive_cutoff_keeps_the_status_of_an_expired_certificate_and_a_cert_hash_does_not() {
    const CERT_HASH: &str = "1.3.36.8.3.13";
    let after = OcspBuilder::of("intermediate", &expired());
    let before = after.clone().issued("20261210000000Z");
    let keeping = after.clone().with_archive_cutoff("20261210000000Z");
    for response in [before, keeping] {
        let report = judged(&expired(), &[], &[], &[response.sign()]);
        assert_eq!(kinds(report.findings()), [FindingKind::OutsideCertificateValidity]);
        assert_eq!(verdict(&report), "INDETERMINATE/OUT_OF_BOUNDS_NOT_REVOKED");
    }
    let sha256 = "2.16.840.1.101.3.4.2.1";
    let sha256 = der::Encode::to_der(&rades::ObjectIdentifier::new_unwrap(sha256)).unwrap();
    let digest = tlv(0x04, &certificate(&expired()).sha256());
    let hash = tlv(0x30, &[tlv(0x30, &sha256), digest].concat());
    let with_hash = after.clone().with(extension(CERT_HASH, false, &hash));
    let keeping_later = after.clone().with_archive_cutoff("20261210000001Z");
    for response in [after, with_hash, keeping_later] {
        let response = response.sign();
        let report = judged(&expired(), &[], &[], std::slice::from_ref(&response));
        let fault = RevocationDataFault::CertificateExpired;
        let found = kinds(report.findings());
        assert!(found.contains(&rejected(&expired(), &response, fault)), "{found:?}");
        assert_eq!(verdict(&report), GENERAL_FAILURE);
    }
}

#[test]
fn the_latest_of_a_crl_and_a_response_decides() {
    let crl = CrlBuilder::of("intermediate");
    let revoking_crl = crl.clone().revoking(&certificate(&signer()), REVOKED, Some(KEY_COMPROMISE));
    let revoking = of_ca().revoking(REVOKED, KEY_COMPROMISE);
    let decided = |crl: Crl, response: OcspResponse| {
        verdict(&judged(&signer(), &[], &[crl], &[response]))
    };
    let later = "20261225000000Z";
    assert_eq!(decided(revoking_crl.clone().issued(later).sign(), of_ca().sign()), REVOKED_NO_POE);
    assert_eq!(decided(crl.clone().issued(later).sign(), revoking.sign()), PASSED);
    assert_eq!(decided(crl.sign(), revoking.clone().issued(later).sign()), REVOKED_NO_POE);
    assert_eq!(decided(revoking_crl.sign(), of_ca().issued(later).sign()), PASSED);
    // As late, the one that revokes.
    assert_eq!(decided(crl.sign(), revoking.sign()), REVOKED_NO_POE);
    // Signed later, but with what was known before the CRL.
    let signed_later = of_ca().produced("20261226000000Z").sign();
    assert_eq!(decided(revoking_crl.issued(later).sign(), signed_later), REVOKED_NO_POE);
}

#[test]
fn a_weak_algorithm_on_the_response_that_decides_is_a_finding() {
    let response = of_ca().sign_with_sha1();
    let report = judged(&signer(), &[], &[], std::slice::from_ref(&response));
    let [FindingKind::WeakAlgorithm { material, algorithm, .. }] = &kinds(report.findings())[..] else {
        panic!("{:?}", report.findings())
    };
    assert_eq!(*material, Material::RevocationDataSignature { data: response.sha256() });
    assert_eq!(algorithm, "SHA-1");
    assert_eq!(verdict(&report), "INDETERMINATE/CRYPTO_CONSTRAINTS_FAILURE_NO_POE");
}

#[test]
fn a_ca_does_not_prove_its_own_status() {
    let own = OcspBuilder::by(
        "intermediate",
        &common::certificate_der("intermediate"),
        "root",
        &common::certificate_der("intermediate"),
    );
    let own = own.sign();
    let ca = common::certificate_der("intermediate");
    let anchors = [common::certificate("root")];
    let mut material = ValidationMaterial::new();
    material.add_certificate(certificate(&ca));
    material.add_ocsp_response(of_ca().sign());
    material.add_ocsp_response(own.clone());
    let context = Context::new(NOW).trust_anchors(&anchors).material(&material);
    let report = report(&sign(&certificate(&signer()), Vec::new()), &context);
    let fault = rades::validation::ResponderFault::Purpose;
    let informs = rejected(&ca, &own, RevocationDataFault::Responder { fault });
    assert_eq!(kinds(report.findings()), [informs, missing(&ca)]);
    assert_eq!(verdict(&report), GENERAL_FAILURE);
}

#[test]
fn a_certificate_with_the_serial_number_of_another_is_told_apart() {
    let serial = tlv(0x02, &[7]);
    let of_root = issue_der("signer-ecdsa", "root", |tbs| tbs[SERIAL].clone_from(&serial));
    let signer = issue_der("signer-rsa", "intermediate", |tbs| tbs[SERIAL] = serial);
    let other = OcspBuilder::of("root", &of_root).revoking(REVOKED, KEY_COMPROMISE);
    let own = OcspBuilder::of("intermediate", &signer);
    let report = judged(&signer, &[], &[], &[other.sign(), own.sign()]);
    assert_eq!(kinds(report.findings()), []);
}
