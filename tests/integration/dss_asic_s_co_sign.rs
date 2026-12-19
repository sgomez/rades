//! The ASiC-S co-signature cases of `tests/asic/cases.tsv` (O-06): containers of rades, DSS and
//! AutoFirma co-signed by rades; `oracles/dss` validates and compares them.

use crate::common;

use rades::asic::{Container, SignatureKind};
use rades::cades::{self, Certificates};
use rades::{DigestAlgorithm, SignatureAlgorithm, SigningTime, xades};

/// 2026-10-21T12:00:00Z, within the test signers' validity.
const SIGNING_TIME: u64 = 1_792_584_000;

/// `container` with its one signature file co-signed by `signer` at `time`.
fn co_sign(container: &[u8], signer: &str, time: u64) -> Vec<u8> {
    let container = Container::open(container).unwrap();
    let file = container.signature_files()[0];
    let time = SigningTime::from_unix_seconds(time).unwrap();
    let certificate = common::certificate(&format!("signer-{signer}"));
    let algorithm = if signer == "rsa" {
        SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256)
    } else {
        SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256)
    };
    let pending = match file.kind() {
        SignatureKind::Cades => {
            let options = cades::Options::default().certificates(Certificates::Chain(vec![
                common::certificate("intermediate"),
            ]));
            container.co_sign_cades(file.name(), &certificate, algorithm, time, &options)
        }
        _ => container.co_sign_xades(
            file.name(),
            &certificate,
            algorithm,
            time,
            &xades::Options::default(),
        ),
    }
    .unwrap();
    let data = &pending.data_to_sign()[0];
    let value = if signer == "rsa" {
        common::sign_rsa_pkcs1("signer-rsa", data)
    } else {
        common::sign_ecdsa(&format!("signer-{signer}"), data)
    };
    pending.complete(&[value]).unwrap().0
}

fn check(name: &str, from: &str, signer: &str, time: u64) {
    let bytes = co_sign(&common::read(from), signer, time);
    let container = Container::open(&bytes).unwrap();
    assert_eq!(container.signature_files().len(), 1);
    common::assert_golden(&format!("asic/{name}.asics"), &bytes);
}

#[test]
fn rades_containers_are_co_signed() {
    for (name, from) in [
        ("s-cades-cosign", "s-cades-rsa-sha256"),
        ("s-xades-cosign", "s-xades-rsa-sha256"),
    ] {
        check(name, &format!("asic/{from}.asics"), "ecdsa", SIGNING_TIME);
    }
}

/// Not compared with DSS: `Fields.java` keys a CAdES signer by its certificate's serial number.
#[test]
fn the_same_certificate_co_signs_a_cades_again() {
    check(
        "s-cades-cosign-same-signer",
        "asic/s-cades-rsa-sha256.asics",
        "rsa",
        SIGNING_TIME + 60,
    );
}

#[test]
fn dss_containers_are_co_signed() {
    for (name, from) in [
        ("foreign-s-cades-cosign", "dss-s-cades"),
        ("foreign-s-xades-cosign", "dss-s-xades"),
    ] {
        check(
            name,
            &format!("asic/foreign/{from}.asics"),
            "ecdsa",
            SIGNING_TIME,
        );
    }
}

/// Only `Dss.java` judges them: `CompareAsic.java` cannot start from AutoFirma's containers.
#[test]
fn autofirma_containers_are_co_signed() {
    for (name, from) in [
        ("autofirma-s-cades-cosign", "asic-s-cades-rsa"),
        ("autofirma-s-xades-cosign", "asic-s-xades-rsa"),
    ] {
        check(
            name,
            &format!("autofirma/{from}.asics"),
            "ecdsa",
            SIGNING_TIME,
        );
    }
}
