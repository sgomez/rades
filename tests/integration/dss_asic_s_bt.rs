//! The ASiC-S B-T cases of `tests/asic/cases.tsv` (`ASiC-S/CBT`, `ASiC-S/XBT`): B-B containers
//! of rades, DSS and AutoFirma augmented by rades; `oracles/dss` validates and compares them.

use crate::common;

use common::FixedRng;
use rades::DigestAlgorithm;
use rades::asic::{Container, SignatureKind, Target};

/// `container` with its one signature stamped by `tests/tsa/<token>.tsr`.
fn augment(container: &[u8], token: &str) -> Vec<u8> {
    let container = Container::open(container).unwrap();
    let file = container.signature_files()[0];
    let target = match file.kind() {
        SignatureKind::Cades => Target::Cades(
            file.cades().unwrap().signers()[0]
                .signature_value()
                .to_vec(),
        ),
        _ => Target::Xades(
            file.xades().unwrap().signatures()[0]
                .id()
                .unwrap()
                .to_owned(),
        ),
    };
    let request = container
        .signature_time_stamp_request(
            file.name(),
            &target,
            DigestAlgorithm::Sha256,
            None,
            &mut FixedRng(0x91),
        )
        .unwrap();
    let token = common::tsa::token(token, &request);
    container
        .add_signature_time_stamp(file.name(), &target, &token)
        .unwrap()
}

fn check(name: &str, from: &str, token: &str) {
    let bytes = augment(&common::read(from), token);
    common::assert_golden(&format!("asic/{name}.asics"), &bytes);
}

#[test]
fn rades_b_b_containers_reach_b_t() {
    for (name, from, token) in [
        ("s-cades-bt", "s-cades-rsa-sha256", "bt-asic-s-cades-rsa"),
        (
            "s-cades-ecdsa-bt",
            "s-cades-ecdsa-sha256",
            "bt-asic-s-cades-ecdsa",
        ),
        ("s-xades-bt", "s-xades-rsa-sha256", "bt-asic-s-xades-rsa"),
        (
            "s-xades-ecdsa-bt",
            "s-xades-ecdsa-sha256",
            "bt-asic-s-xades-ecdsa",
        ),
    ] {
        check(name, &format!("asic/{from}.asics"), token);
    }
}

#[test]
fn dss_b_b_containers_reach_b_t() {
    for (name, from, token) in [
        ("foreign-s-cades-bt", "dss-s-cades", "bt-asic-dss-s-cades"),
        ("foreign-s-xades-bt", "dss-s-xades", "bt-asic-dss-s-xades"),
    ] {
        check(name, &format!("asic/foreign/{from}.asics"), token);
    }
}

#[test]
fn autofirma_b_b_containers_reach_b_t() {
    for (name, from, token) in [
        (
            "autofirma-s-cades-bt",
            "asic-s-cades-rsa",
            "bt-asic-autofirma-s-cades",
        ),
        (
            "autofirma-s-xades-bt",
            "asic-s-xades-rsa",
            "bt-asic-autofirma-s-xades",
        ),
    ] {
        check(name, &format!("autofirma/{from}.asics"), token);
    }
}
