//! The CAdES B-T of `tests/revocation`, stamped on 2026-06-01.

use crate::common;

use common::revocation::cades_bt;

fn assert_stamps(golden: &str, signer: &str, ca: &str, tsa: &str) {
    let signature = cades_bt(signer, &[ca], tsa);
    common::assert_golden(&format!("revocation/{golden}.p7m"), &signature);
}

#[test]
fn a_time_stamped_signature() {
    assert_stamps("bt", "signer", "ca", "tsa");
}

#[test]
fn a_time_stamp_of_an_unknown_root() {
    assert_stamps("bt-unknown-tsa", "signer", "ca", "tsa-unknown");
}

#[test]
fn a_time_stamp_of_an_expired_tsa() {
    assert_stamps("bt-expired-tsa", "signer", "ca", "tsa-expired");
}

#[test]
fn an_expired_signer_stamped_while_valid() {
    assert_stamps("bt-signer-expired", "signer-expired", "ca", "tsa");
}

#[test]
fn an_expired_ca_stamped_while_valid() {
    assert_stamps("bt-ca-lapsed", "signer-ca-lapsed", "ca-lapsed", "tsa");
}
