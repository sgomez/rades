//! Time stamps on the cases of `dss_cades_bb.rs`; `oracles/dss` validates them and has DSS add the same tokens.

use crate::common;

use common::tsa::stamp;
use rades::DigestAlgorithm::{Sha256, Sha512};

fn base(name: &str) -> Vec<u8> {
    common::read(&format!("dss/{name}.p7m"))
}

/// `CAdESExtensionBToTTest`.
#[test]
fn a_signature_is_time_stamped_and_then_again() {
    let once = stamp(&base("rsa-sha512"), "signer-rsa", Sha256, "bt-dss-rsa");
    common::assert_golden("dss/time-stamped.p7m", &once);
    let twice = stamp(&once, "signer-rsa", Sha512, "bt-dss-rsa-second");
    common::assert_golden("dss/time-stamped-twice.p7m", &twice);
}

/// DSS time-stamps every signer of a file in one go.
#[test]
fn every_signer_is_time_stamped() {
    let first = stamp(
        &base("co-signed-attached"),
        "signer-rsa",
        Sha256,
        "bt-dss-rsa",
    );
    let both = stamp(&first, "signer-ecdsa", Sha256, "bt-dss-ecdsa");
    common::assert_golden("dss/time-stamped-co-signed.p7m", &both);
}
