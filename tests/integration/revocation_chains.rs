//! The signatures of `tests/revocation` whose chain has a fault, and that of the expired signer.

use crate::common;

use common::revocation::cades;

fn assert_signs(golden: &str, signer: &str, chain: &[&str]) {
    common::assert_golden(&format!("revocation/{golden}.p7m"), &cades(signer, chain));
}

#[test]
fn an_expired_signer() {
    assert_signs("bb-signer-expired", "signer-expired", &["ca"]);
}

#[test]
fn an_unknown_root() {
    assert_signs("bb-unknown-root", "signer-ca-unknown", &["ca-unknown"]);
}

#[test]
fn an_intermediate_that_is_not_given() {
    assert_signs("bb-no-intermediate", "signer-ca-other", &[]);
}

#[test]
fn a_signer_certificate_with_a_bad_signature() {
    assert_signs("bb-signer-bad-signature", "signer-bad-certificate", &["ca"]);
}

#[test]
fn a_ca_certificate_with_a_bad_signature() {
    let chain = ["ca-bad-certificate"];
    assert_signs("bb-ca-bad-signature", "signer-ca-tampered", &chain);
}

#[test]
fn an_intermediate_that_is_no_ca() {
    assert_signs("bb-ca-not-ca", "signer-ca-not-ca", &["ca-not-ca"]);
}

#[test]
fn a_ca_without_key_cert_sign() {
    let chain = ["ca-no-cert-sign"];
    assert_signs("bb-ca-no-cert-sign", "signer-ca-no-cert-sign", &chain);
}

#[test]
fn a_path_longer_than_its_ca_allows() {
    assert_signs("bb-path-length", "signer-ca-sub", &["ca-sub", "ca"]);
}

#[test]
fn a_signer_outside_the_name_constraints() {
    let chain = ["ca-name-constraints"];
    assert_signs("bb-name-constraints", "signer-ca-name-constraints", &chain);
}

#[test]
fn a_ca_with_an_unknown_critical_extension() {
    assert_signs("bb-ca-critical", "signer-ca-critical", &["ca-critical"]);
}

#[test]
fn a_signer_with_an_unknown_critical_extension() {
    assert_signs("bb-signer-critical", "signer-critical", &["ca"]);
}

#[test]
fn an_expired_ca() {
    assert_signs("bb-ca-lapsed", "signer-ca-lapsed", &["ca-lapsed"]);
}
