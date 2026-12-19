//! Building RFC 3161 time-stamp requests.

use crate::common;

use common::FixedRng;
use rades::time_stamp::TimeStampRequest;
use rades::{DigestAlgorithm, Error, ObjectIdentifier};

const POLICY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.3.4.1");
const DIGEST: [u8; 32] = [0xab; 32];

/// `TimeStampReq` over `DIGEST` with SHA-256, the fields after the imprint being `rest`.
fn expected(rest: &[u8]) -> Vec<u8> {
    let mut imprint =
        b"\x30\x2f\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01\x04\x20".to_vec();
    imprint.extend(DIGEST);
    let mut out = vec![
        0x30,
        u8::try_from(3 + imprint.len() + rest.len()).unwrap(),
        2,
        1,
        1,
    ];
    out.extend(imprint);
    out.extend(rest);
    out
}

fn request(policy: Option<ObjectIdentifier>, random: u8) -> Vec<u8> {
    TimeStampRequest::new(
        DigestAlgorithm::Sha256,
        &DIGEST,
        policy,
        &mut FixedRng(random),
    )
    .unwrap()
    .as_bytes()
    .to_vec()
}

#[test]
fn a_request_has_the_imprint_the_nonce_and_asks_for_the_certificate() {
    assert_eq!(
        request(None, 0x11),
        expected(b"\x02\x08\x11\x11\x11\x11\x11\x11\x11\x11\x01\x01\xff")
    );
}

#[test]
fn a_request_names_the_policy_when_given() {
    assert_eq!(
        request(Some(POLICY), 0x11),
        expected(b"\x06\x04\x2a\x03\x04\x01\x02\x08\x11\x11\x11\x11\x11\x11\x11\x11\x01\x01\xff")
    );
}

#[test]
fn the_nonce_is_a_positive_integer_whatever_the_generator_gives() {
    assert_eq!(
        request(None, 0xff),
        expected(b"\x02\x09\x00\xff\xff\xff\xff\xff\xff\xff\xff\x01\x01\xff")
    );
    assert_eq!(request(None, 0), expected(b"\x02\x01\x00\x01\x01\xff"));
}

#[test]
fn a_digest_of_another_length_is_rejected() {
    let error = TimeStampRequest::new(DigestAlgorithm::Sha384, &DIGEST, None, &mut FixedRng(1))
        .unwrap_err();
    assert_eq!(
        error,
        Error::DigestLength {
            algorithm: DigestAlgorithm::Sha384,
            expected: 48,
            actual: 32
        }
    );
}

/// `tests/pki/generate.sh` has OpenSSL's TSA answer these requests.
#[test]
fn requests_match_those_openssl_answered() {
    for name in ["content", "policy", "other", "refused"] {
        common::assert_golden(
            &format!("tsa/{name}.tsq"),
            common::time_stamp_request(name).as_bytes(),
        );
    }
}
