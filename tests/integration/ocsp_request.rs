//! Building OCSP requests and checking their responses.

use std::time::Duration;

use rades::Error;
use rades::ocsp::{OcspError, OcspRequest, OcspResponse, OcspStatus};

use crate::common;
use common::FixedRng;

fn request(signer: &str) -> OcspRequest {
    OcspRequest::new(
        &common::certificate(signer),
        &common::certificate("intermediate"),
        &mut FixedRng(0x11),
    )
    .unwrap()
}

/// `tests/ocsp/Generate.java` has `BouncyCastle` encode the same request.
#[test]
fn a_request_has_the_sha1_cert_id_and_a_nonce_of_32_octets() {
    assert_eq!(
        request("signer-rsa").as_bytes(),
        common::read("ocsp/request.der")
    );
}

/// 2026-01-01, as `tests/ocsp/Generate.java` sets it.
const THIS_UPDATE: Duration = Duration::from_secs(1_767_225_600);

fn response(name: &str) -> Vec<u8> {
    common::read(&format!("ocsp/{name}.ocsp"))
}

#[test]
fn the_response_to_a_request_is_accepted_and_keeps_its_bytes_and_fractions_of_a_second() {
    let received = response("good");
    let response = request("signer-rsa").check(&received).unwrap();

    assert_eq!(response.as_bytes(), received);
    assert_eq!(
        response.produced_at(),
        THIS_UPDATE + Duration::from_millis(125)
    );
    let entry = response
        .entry(
            &common::certificate("signer-rsa"),
            &common::certificate("intermediate"),
        )
        .unwrap();
    assert_eq!(entry.status(), OcspStatus::Good);
    assert_eq!(entry.this_update(), THIS_UPDATE + Duration::from_millis(500));
    assert_eq!(
        entry.next_update(),
        Some(THIS_UPDATE + Duration::from_secs(31 * 86_400) + Duration::from_millis(250))
    );
}

fn rejection(response: &[u8]) -> OcspError {
    match request("signer-rsa").check(response) {
        Err(Error::Ocsp(error)) => error,
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_response_with_another_nonce_is_an_error() {
    assert_eq!(rejection(&response("wrong-nonce")), OcspError::NonceMismatch);
}

#[test]
fn a_response_without_a_nonce_is_accepted() {
    assert!(request("signer-rsa").check(&response("no-nonce")).is_ok());
}

#[test]
fn a_response_for_another_certificate_is_an_error() {
    assert_eq!(
        rejection(&response("other-certificate")),
        OcspError::CertificateMismatch
    );
}

#[test]
fn an_error_status_is_an_error() {
    // An `OCSPResponse` of status `tryLater` alone.
    let refused = b"\x30\x03\x0a\x01\x03";

    assert_eq!(rejection(refused), OcspError::Refused { status: 3 });
    assert_eq!(
        OcspResponse::from_der(refused),
        Err(OcspError::Refused { status: 3 }.into())
    );
}
