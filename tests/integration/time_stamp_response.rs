//! Checking RFC 3161 time-stamp responses and reading their token.

use crate::common;

use std::time::Duration;

use common::{FixedRng, TSA_POLICY, der_tlv, read, split, substitute, time_stamp_request};
use rades::time_stamp::{TimeStampError, TimeStampRequest, TimeStampToken};
use rades::{DigestAlgorithm, Error, ObjectIdentifier};
use sha2::Digest as _;

const SHA256: &str = "2.16.840.1.101.3.4.2.1";
const SHA512: &str = "2.16.840.1.101.3.4.2.3";
const SHA256_TLV: &[u8] = b"\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01";
const SHA256_WITH_NULL: &[u8] = b"\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01\x05\x00";
const MD5: &[u8] = b"\x30\x0a\x06\x08\x2a\x86\x48\x86\xf7\x0d\x02\x05";
const SHA1: &[u8] = b"\x30\x07\x06\x05\x2b\x0e\x03\x02\x1a";
const ID_DATA: &[u8] = b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x01";
const ID_SIGNED_DATA: &[u8] = b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02";
const ID_TST_INFO: &[u8] = b"\x06\x0b\x2a\x86\x48\x86\xf7\x0d\x01\x09\x10\x01\x04";
const ID_SIGNING_CERTIFICATE_V2: &[u8] = b"\x06\x0b\x2a\x86\x48\x86\xf7\x0d\x01\x09\x10\x02\x2f";
const REFUSED_STATUS: &[u8] = b"\x30\x03\x02\x01\x02";
const GRANTED: &[u8] = b"\x30\x03\x02\x01\x00";

fn response(name: &str) -> Vec<u8> {
    read(&format!("tsa/{name}.tsr"))
}

fn check(response: &[u8]) -> Result<TimeStampToken, Error> {
    time_stamp_request("content").check(response)
}

fn malformed(response: &[u8]) -> String {
    match check(response).unwrap_err() {
        Error::TimeStamp(TimeStampError::Malformed(reason)) => reason,
        error => panic!("{error:?}"),
    }
}

fn content_digest() -> Vec<u8> {
    sha2::Sha256::digest(read("cades/content.txt")).to_vec()
}

/// The elements one after another in `der`.
fn elements(mut der: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    while !der.is_empty() {
        let tail = split(der).2;
        out.push(&der[..der.len() - tail.len()]);
        der = tail;
    }
    out
}

fn children(der: &[u8]) -> Vec<&[u8]> {
    elements(split(der).1)
}

fn signed_data(response: &[u8]) -> Vec<&[u8]> {
    children(children(children(children(response)[1])[1])[0])
}

fn signer_info(response: &[u8]) -> &[u8] {
    children(signed_data(response).last().unwrap())[0]
}

/// The `OCTET STRING` with the `TSTInfo`.
fn e_content(response: &[u8]) -> &[u8] {
    children(children(signed_data(response)[2])[1])[0]
}

/// The response to `content.tsq` with an element of its `TSTInfo` changed.
fn with_info(from: &[u8], to: &[u8]) -> Vec<u8> {
    let response = response("content");
    let octets = e_content(&response);
    let info = substitute(split(octets).1, from, to);
    substitute(&response, octets, &der_tlv(0x04, &info))
}

/// The response to `content.tsq` with its `GeneralizedTime` changed.
fn with_time(time: &[u8]) -> Vec<u8> {
    let response = response("content");
    let time_tlv = children(split(e_content(&response)).1)[4].to_vec();
    with_info(&time_tlv, &der_tlv(0x18, time))
}

/// The response to `content.tsq` with its `ESSCertIDv2` changed.
fn with_cert_id(cert_id: &[u8]) -> Vec<u8> {
    let hash = sha2::Sha256::digest(common::certificate_der("tsa"));
    substitute(
        &response("content"),
        &der_tlv(0x30, &der_tlv(0x04, &hash)),
        &der_tlv(0x30, cert_id),
    )
}

/// The `IssuerSerial` of a certificate of the test PKI.
fn issuer_serial(name: &str) -> Vec<u8> {
    let der = common::certificate_der(name);
    let tbs = children(children(&der)[0]);
    let issuer = der_tlv(0x30, &der_tlv(0xa4, tbs[3]));
    der_tlv(0x30, &[&issuer, tbs[1]].concat())
}

#[test]
fn a_token_tells_what_the_tsa_stated() {
    let token = check(&response("content")).unwrap();
    assert_eq!(token.time(), Duration::from_secs(1_797_120_515));
    assert_eq!(token.policy(), ObjectIdentifier::new_unwrap("1.2.3.4.1"));
    assert_eq!(
        token.serial_number(),
        0x6653_59f1_9df1_5d60_u64.to_be_bytes()
    );
    assert_eq!(token.imprint().algorithm().to_string(), SHA256);
    assert_eq!(token.imprint().digest(), content_digest());
    assert_eq!(token.certificate(), Some(&common::certificate("tsa")));
}

#[test]
fn a_token_with_fractions_a_chain_and_the_requested_policy_is_accepted() {
    let token = time_stamp_request("policy")
        .check(&response("policy"))
        .unwrap();
    assert_eq!(token.time(), Duration::from_millis(1_797_120_515_823));
    assert_eq!(token.policy(), TSA_POLICY);
    assert_eq!(token.imprint().algorithm().to_string(), SHA512);
    assert_eq!(token.certificate(), Some(&common::certificate("tsa")));
}

#[test]
fn the_token_is_kept_as_the_tsa_returned_it() {
    let der = response("content");
    assert_eq!(check(&der).unwrap().as_bytes(), children(&der)[1]);

    let kept = common::certificates();
    let token = common::indefinite(children(&der)[1], &kept);
    assert_eq!(
        check(&common::indefinite(&der, &kept)).unwrap().as_bytes(),
        token
    );
}

#[test]
fn a_token_in_ber_says_the_same_as_in_der() {
    for name in ["content", "policy"] {
        let request = time_stamp_request(name);
        let der = request.check(&response(name)).unwrap();
        let ber = common::indefinite(&response(name), &common::certificates());
        let ber = request.check(&ber).unwrap();
        assert_eq!(ber.time(), der.time());
        assert_eq!(ber.policy(), der.policy());
        assert_eq!(ber.serial_number(), der.serial_number());
        assert_eq!(ber.imprint(), der.imprint());
        assert_eq!(ber.certificate(), der.certificate());
    }
}

#[test]
fn a_token_granted_with_modifications_is_accepted() {
    let response = substitute(&response("content"), GRANTED, b"\x30\x03\x02\x01\x01");
    check(&response).unwrap();
}

#[test]
fn a_refusal_says_why() {
    assert_eq!(
        time_stamp_request("refused").check(&response("refused")),
        Err(TimeStampError::Refused {
            status: 2,
            reason: "Requested policy is not supported.; unacceptedPolicy".to_owned()
        }
        .into())
    );
    let bare = der_tlv(0x30, REFUSED_STATUS);
    assert_eq!(
        check(&bare).unwrap_err().to_string(),
        "time stamp refused with status 2"
    );
}

#[test]
fn a_refusal_with_a_token_is_still_a_refusal() {
    let response = substitute(&response("content"), GRANTED, REFUSED_STATUS);
    assert!(matches!(
        check(&response),
        Err(Error::TimeStamp(TimeStampError::Refused { status: 2, .. }))
    ));
}

#[test]
fn a_stamp_of_another_digest_is_rejected() {
    let request =
        TimeStampRequest::new(DigestAlgorithm::Sha256, &[0; 32], None, &mut FixedRng(0x91))
            .unwrap();
    assert_eq!(
        request.check(&response("content")),
        Err(TimeStampError::ImprintMismatch.into())
    );
}

#[test]
fn a_stamp_with_another_digest_algorithm_is_rejected() {
    let request = TimeStampRequest::new(
        DigestAlgorithm::Sha3_256,
        &content_digest(),
        None,
        &mut FixedRng(0x91),
    )
    .unwrap();
    assert_eq!(
        request.check(&response("content")),
        Err(TimeStampError::DigestAlgorithmMismatch {
            expected: DigestAlgorithm::Sha3_256,
            actual: SHA256.to_owned()
        }
        .into())
    );
}

#[test]
fn a_stamp_with_another_nonce_or_none_is_rejected() {
    let request = TimeStampRequest::new(
        DigestAlgorithm::Sha256,
        &content_digest(),
        None,
        &mut FixedRng(0x92),
    )
    .unwrap();
    assert_eq!(
        request.check(&response("content")),
        Err(TimeStampError::NonceMismatch.into())
    );
    let nonce = b"\x02\x09\x00\x91\x91\x91\x91\x91\x91\x91\x91";
    assert_eq!(
        check(&with_info(nonce, b"")),
        Err(TimeStampError::NonceMismatch.into())
    );
}

#[test]
fn a_stamp_under_another_policy_is_rejected() {
    let request = TimeStampRequest::new(
        DigestAlgorithm::Sha256,
        &content_digest(),
        Some(TSA_POLICY),
        &mut FixedRng(0x91),
    )
    .unwrap();
    assert_eq!(
        request.check(&response("content")),
        Err(TimeStampError::PolicyMismatch {
            expected: "1.2.3.4.2".to_owned(),
            actual: "1.2.3.4.1".to_owned()
        }
        .into())
    );
}

#[test]
fn a_token_that_is_not_signed_data_over_a_tst_info_is_rejected() {
    for (from, to, content_type) in [
        (ID_SIGNED_DATA, ID_DATA, "1.2.840.113549.1.7.1"),
        (ID_TST_INFO, ID_DATA, "1.2.840.113549.1.7.1"),
    ] {
        assert_eq!(
            check(&substitute(&response("content"), from, to)),
            Err(TimeStampError::NotToken {
                content_type: content_type.to_owned()
            }
            .into())
        );
    }
}

#[test]
fn a_token_without_exactly_one_signer_is_rejected() {
    let response = response("content");
    let signer = signer_info(&response);
    for actual in [0, 2] {
        assert_eq!(
            check(&substitute(&response, signer, &signer.repeat(actual))),
            Err(TimeStampError::SignerCount { actual }.into())
        );
    }
}

#[test]
fn a_token_without_its_signers_certificate_is_rejected() {
    let certificate = common::certificate_der("tsa");
    for other in [vec![], common::certificate_der("signer-rsa")] {
        assert_eq!(
            check(&substitute(&response("content"), &certificate, &other)),
            Err(TimeStampError::MissingCertificate.into())
        );
    }
}

#[test]
fn a_token_without_the_signing_certificate_attribute_is_rejected() {
    assert_eq!(
        check(&substitute(
            &response("content"),
            ID_SIGNING_CERTIFICATE_V2,
            ID_DATA
        )),
        Err(TimeStampError::MissingSigningCertificate.into())
    );
}

#[test]
fn a_signing_certificate_attribute_that_names_another_certificate_is_rejected() {
    let hash = der_tlv(0x04, &sha2::Sha256::digest(common::certificate_der("tsa")));
    let other = der_tlv(
        0x04,
        &sha2::Sha256::digest(common::certificate_der("signer-rsa")),
    );
    for cert_id in [
        other.clone(),
        [other, issuer_serial("tsa")].concat(),
        [hash, issuer_serial("signer-rsa")].concat(),
        [SHA1, &der_tlv(0x04, &[0; 20]), &issuer_serial("signer-rsa")].concat(),
    ] {
        assert_eq!(
            check(&with_cert_id(&cert_id)),
            Err(TimeStampError::SigningCertificateMismatch.into())
        );
    }
}

#[test]
fn a_certificate_whose_hash_is_not_computed_needs_its_issuer_and_serial() {
    assert_eq!(
        check(&response("content-v1")),
        Err(TimeStampError::UnsupportedCertificateHash {
            algorithm: "1.3.14.3.2.26".to_owned()
        }
        .into())
    );
    let cert_id = [SHA1, &der_tlv(0x04, &[0; 20]), &issuer_serial("tsa")].concat();
    check(&with_cert_id(&cert_id)).unwrap();
}

/// DER omits the default `critical FALSE`, but a certificate in the wild may have it.
#[test]
fn the_certificate_is_hashed_as_received() {
    let certificate = common::certificate_der("tsa");
    let key_identifier = b"\x06\x03\x55\x1d\x0e";
    let explicit = [&key_identifier[..], b"\x01\x01\x00"].concat();
    let odd = substitute(&certificate, key_identifier, &explicit);
    let response = with_cert_id(&der_tlv(0x04, &sha2::Sha256::digest(&odd)));
    check(&substitute(&response, &certificate, &odd)).unwrap();
}

#[test]
fn md5_is_rejected_anywhere_in_a_token() {
    let rejected = Err(Error::RejectedDigestAlgorithm("MD5".to_owned()));
    let response = response("content");
    assert_eq!(
        check(&substitute(&response, SHA256_WITH_NULL, MD5)),
        rejected
    );
    let sha256 = der_tlv(0x30, SHA256_TLV);
    assert_eq!(check(&with_info(&sha256, MD5)), rejected);
    let cert_id = [MD5, &der_tlv(0x04, &[0; 16]), &issuer_serial("tsa")].concat();
    assert_eq!(check(&with_cert_id(&cert_id)), rejected);
}

#[test]
fn a_granted_response_without_a_token_is_malformed() {
    assert_eq!(malformed(&der_tlv(0x30, GRANTED)), "missing element");
}

#[test]
fn a_token_without_content_is_malformed() {
    let response = response("content");
    let explicit = children(signed_data(&response)[2])[1];
    assert_eq!(
        malformed(&substitute(&response, explicit, b"")),
        "missing element"
    );
}

#[test]
fn a_time_is_read_to_the_nanosecond() {
    for (time, expected) in [
        (&b"19700101000000Z"[..], Duration::ZERO),
        (b"20001231235959.5Z", Duration::from_millis(978_307_199_500)),
        (
            b"20001231235959.1234567899Z",
            Duration::new(978_307_199, 123_456_789),
        ),
    ] {
        assert_eq!(check(&with_time(time)).unwrap().time(), expected);
    }
}

#[test]
fn a_malformed_time_is_an_error() {
    for time in [
        &b""[..],
        b"Z",
        b"20001231235959",
        b"20001231235959.Z",
        b"20001231235959,5Z",
        b"20001231235959.5xZ",
        b"2000123123595xZ",
        b"20001331235959Z",
        b"200012312359Z",
        b"20001231235959+0100",
    ] {
        malformed(&with_time(time));
    }
}

#[test]
fn truncated_responses_are_malformed() {
    let der = response("content");
    let ber = common::indefinite(&der, &common::certificates());
    for response in [der, ber] {
        for len in 0..response.len() {
            malformed(&response[..len]);
        }
    }
}

#[test]
fn corrupted_responses_do_not_panic() {
    let der = response("content");
    let ber = common::indefinite(&der, &common::certificates());
    for response in [der, ber, response("refused")] {
        for at in 0..response.len() {
            for flip in [0x01, 0x20, 0x80, 0xff] {
                let mut corrupted = response.clone();
                corrupted[at] ^= flip;
                let _ = check(&corrupted);
            }
        }
    }
}

#[test]
fn bytes_after_the_response_are_malformed() {
    let mut response = response("content");
    response.push(0);
    assert_eq!(
        malformed(&response),
        "unexpected data after the last element"
    );
}

#[test]
fn a_certificate_in_ber_makes_the_token_malformed() {
    malformed(&common::indefinite(&response("content"), &[]));
}

#[test]
fn a_refusal_names_every_failure() {
    // Bits 0, 2, 5, 14 to 17, 25 and 26, the last one unknown to RFC 3161.
    let failures = b"\x03\x05\x05\xa4\x03\xc0\x60";
    let status = der_tlv(0x30, &[b"\x02\x01\x05", &failures[..]].concat());
    assert_eq!(
        check(&der_tlv(0x30, &status)).unwrap_err().to_string(),
        "time stamp refused with status 5: badAlg; badRequest; badDataFormat; timeNotAvailable; \
         unacceptedPolicy; unacceptedExtension; addInfoNotAvailable; systemFailure; failure 26"
    );
}
