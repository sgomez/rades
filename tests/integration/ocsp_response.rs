//! Building OCSP responses from bytes with no request, as cached ones.

use std::time::Duration;

use rades::ocsp::{OcspError, OcspResponse, OcspStatus};
use rades::validation::ValidationMaterial;
use rades::{Error, RevocationReason};
use sha2::{Digest as _, Sha256};

use crate::common;
use crate::common::cms::{children, tlv};

fn read(name: &str) -> Vec<u8> {
    common::read(&format!("ocsp/{name}.ocsp"))
}

fn status(response: &OcspResponse, signer: &str, issuer: &str) -> Option<OcspStatus> {
    response
        .entry(
            &common::certificate(signer),
            &common::certificate(issuer),
        )
        .map(rades::ocsp::OcspEntry::status)
}

#[test]
fn each_certificate_has_its_own_status() {
    let response = OcspResponse::from_der(&read("revoked")).unwrap();

    assert_eq!(
        status(&response, "signer-rsa", "intermediate"),
        Some(OcspStatus::Revoked {
            // 2025-12-01 and three quarters of a second.
            time: Duration::from_millis(1_764_547_200_750),
            reason: Some(RevocationReason::KeyCompromise),
        })
    );
    assert_eq!(
        status(&response, "signer-ecdsa", "intermediate"),
        Some(OcspStatus::Unknown)
    );
    assert_eq!(status(&response, "signer-ed25519", "intermediate"), None);
    assert_eq!(status(&response, "signer-rsa", "root"), None);
}

#[test]
fn a_response_by_key_hash_with_a_certificate_and_a_sha256_cert_id_is_read() {
    let response = OcspResponse::from_der(&read("no-nonce")).unwrap();

    assert_eq!(
        status(&response, "signer-rsa", "intermediate"),
        Some(OcspStatus::Good)
    );
}

#[test]
fn a_response_is_named_by_the_digest_of_its_bytes() {
    let der = read("good");
    let response = OcspResponse::from_der(&der).unwrap();

    assert_eq!(response.sha256()[..], Sha256::digest(&der)[..]);
}

/// `good` with the fields of its `ResponseData` edited, which breaks its signature.
fn edited(edit: impl FnOnce(&mut Vec<Vec<u8>>)) -> Vec<u8> {
    let response = children(&read("good"));
    let bytes = children(&children(&response[1])[0]);
    let mut basic = children(&children(&bytes[1])[0]);
    let mut data = children(&basic[0]);
    edit(&mut data);
    basic[0] = tlv(0x30, &data.concat());
    let basic = tlv(0x04, &tlv(0x30, &basic.concat()));
    let bytes = tlv(0x30, &[&bytes[0][..], &basic].concat());
    tlv(0x30, &[&response[0][..], &tlv(0xa0, &bytes)].concat())
}

#[test]
fn only_version_1_is_read() {
    let of_version = |version| edited(|data| data.insert(0, tlv(0xa0, &[0x02, 1, version])));

    assert!(OcspResponse::from_der(&of_version(0)).is_ok());
    assert!(rejected(&of_version(1)));
}

#[test]
fn a_status_with_no_details_has_to_be_empty() {
    let with_status = |tag, contents: &[u8]| {
        edited(|data| {
            let mut single = children(&children(&data[2])[0]);
            single[1] = tlv(tag, contents);
            data[2] = tlv(0x30, &tlv(0x30, &single.concat()));
        })
    };

    for tag in [0x80, 0x82] {
        assert!(OcspResponse::from_der(&with_status(tag, b"")).is_ok());
        assert!(rejected(&with_status(tag, b"\x00")));
    }
}

#[test]
fn an_error_says_what_is_wrong() {
    let error = OcspError::Refused { status: 6 };
    assert_eq!(error.to_string(), "ocsp request refused with status 6");
}

fn rejected(der: &[u8]) -> bool {
    matches!(
        OcspResponse::from_der(der),
        Err(Error::Ocsp(OcspError::Malformed(_)))
    )
}

#[test]
fn another_response_type_is_an_error() {
    let other = common::replace(
        &read("good"),
        b"\x2b\x06\x01\x05\x05\x07\x30\x01\x01",
        b"\x2b\x06\x01\x05\x05\x07\x30\x01\x09",
    );

    assert_eq!(
        OcspResponse::from_der(&other),
        Err(OcspError::UnsupportedResponseType {
            response_type: "1.3.6.1.5.5.7.48.1.9".to_owned()
        }
        .into())
    );
}

#[test]
fn foreign_input_is_an_error() {
    assert!(rejected(b""));
    assert!(rejected(b"<html>not found</html>"));
    assert!(rejected(b"\x30\x00"));
    assert!(rejected(&common::certificate_der("signer-rsa")));
    assert!(rejected(&common::read("tsa/content.tsr")));
    assert!(rejected(&common::read("crl/v2.crl")));
    assert!(rejected(&common::read("ocsp/request.der")));
}

#[test]
fn truncated_or_followed_input_is_an_error() {
    let der = read("no-nonce");

    for length in 0..der.len() {
        assert!(rejected(&der[..length]), "{length} bytes");
    }
    assert!(rejected(&[&der[..], &[0]].concat()));
}

#[test]
fn no_altered_byte_makes_it_panic() {
    let certificate = common::certificate("signer-rsa");
    let issuer = common::certificate("intermediate");
    for name in ["good", "no-nonce", "revoked"] {
        let der = read(name);
        for at in 0..der.len() {
            for byte in [0x00, 0x01, 0x30, 0x80, 0x84, 0xff] {
                let mut altered = der.clone();
                altered[at] = byte;
                if let Ok(response) = OcspResponse::from_der(&altered) {
                    let _ = response.entry(&certificate, &issuer);
                }
            }
        }
    }
}

#[test]
fn validation_material_keeps_the_ocsp_responses_it_is_given() {
    let response = |name| OcspResponse::from_der(&read(name)).unwrap();
    let mut material = ValidationMaterial::new();
    material.add_ocsp_response(response("good"));
    material.add_ocsp_response(response("revoked"));

    assert_eq!(
        material.ocsp_responses(),
        [response("good"), response("revoked")]
    );
}
