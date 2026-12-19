//! CAdES, PAdES and XAdES hash with the signature's digest algorithm, so they refuse Ed25519.

use crate::common;

use rades::cades::{self, Content};
use rades::pades::Document;
use rades::xades;
use rades::{Error, SignatureAlgorithm, SigningTime};

const SIGNER: &str = "signer-ed25519";

fn time() -> SigningTime {
    SigningTime::from_unix_seconds(common::pades::SIGNING_TIME).unwrap()
}

fn refused(format: &'static str) -> Error {
    Error::AlgorithmNotInFormat {
        algorithm: SignatureAlgorithm::Ed25519,
        format,
    }
}

#[test]
fn cades_refuses_ed25519() {
    let error = cades::sign(
        Content::Detached(b"hello"),
        &common::certificate(SIGNER),
        SignatureAlgorithm::Ed25519,
        time(),
        &cades::Options::default(),
    )
    .unwrap_err();
    assert_eq!(error, refused("CAdES"));
}

#[test]
fn pades_refuses_ed25519() {
    let pdf = common::pdf::one_page("", &[]).build();
    let error = Document::open(&pdf)
        .unwrap()
        .sign(
            &common::certificate(SIGNER),
            SignatureAlgorithm::Ed25519,
            time(),
            &rades::pades::Options::default(),
            &mut common::FixedRng(0x91),
        )
        .unwrap_err();
    assert_eq!(error, refused("PAdES"));
}

#[test]
fn xades_refuses_ed25519() {
    let error = xades::sign_enveloping(
        b"hello",
        "text/plain",
        &common::certificate(SIGNER),
        SignatureAlgorithm::Ed25519,
        time(),
        &xades::Options::default(),
    )
    .unwrap_err();
    assert_eq!(error, refused("XAdES"));
}
