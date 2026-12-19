//! Ed25519: `EdDSA` in `JAdES`, a message signed whole rather than a digest.

use crate::common;

use base64ct::{Base64, Base64UrlUnpadded, Encoding as _};
use rades::jades::{self, Options, Payload, PendingSignature, Serialization};
use rades::{Error, SignatureAlgorithm, SignatureValue, SigningTime};
use sha2::Digest as _;

const PAYLOAD: &[u8] = b"Hello, JAdES!\n";
/// 2026-10-21T12:00:00Z, within the test signers' validity.
const TIME: u64 = 1_792_584_000;
const SIGNER: &str = "signer-ed25519";

fn b64url(bytes: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(bytes)
}

fn pending(serialization: Serialization) -> PendingSignature {
    jades::sign(
        Payload::Attached(PAYLOAD),
        serialization,
        &common::certificate(SIGNER),
        SignatureAlgorithm::Ed25519,
        SigningTime::from_unix_seconds(TIME).unwrap(),
        &Options::default(),
    )
    .unwrap()
}

#[test]
fn ed25519_hashes_with_nothing() {
    assert_eq!(SignatureAlgorithm::Ed25519.digest_algorithm(), None);
}

#[test]
fn eddsa_is_written_in_each_serialization() {
    let der = common::certificate_der(SIGNER);
    let header = format!(
        r#"{{"alg":"EdDSA","iat":{TIME},"x5t#S256":"{}","x5c":["{}"]}}"#,
        b64url(&sha2::Sha256::digest(&der)),
        Base64::encode_string(&der)
    );
    let input = format!("{}.{}", b64url(header.as_bytes()), b64url(PAYLOAD));
    for serialization in [
        Serialization::Compact,
        Serialization::Flattened,
        Serialization::General,
    ] {
        let pending = pending(serialization);
        let data = pending.data_to_sign()[0].clone();
        assert_eq!(data.bytes(), input.as_bytes(), "{serialization:?}");
        let value = common::sign_ed25519(SIGNER, &data);
        let jws = String::from_utf8(pending.complete(&[value]).unwrap()).unwrap();
        assert!(
            jws.contains(&b64url(header.as_bytes())),
            "{serialization:?}"
        );
    }
}

#[test]
fn the_value_is_written_as_the_key_gives_it() {
    let pending = pending(Serialization::Compact);
    let value = common::sign_ed25519_bytes(SIGNER, &pending.data_to_sign()[0]);
    let signature = b64url(&value);
    let jws = pending.complete(&[SignatureValue::new(value)]).unwrap();
    let jws = String::from_utf8(jws).unwrap();
    assert!(jws.ends_with(&format!(".{signature}")));
}

#[test]
fn a_value_of_another_length_is_refused() {
    for length in [63, 65] {
        let error = pending(Serialization::Flattened)
            .complete(&[SignatureValue::new(vec![1; length])])
            .unwrap_err();
        assert_eq!(
            error,
            Error::SignatureValueLength {
                expected: 64,
                actual: length
            }
        );
    }
}

#[test]
fn the_data_to_sign_has_no_digest() {
    let pending = pending(Serialization::Compact);
    let data = &pending.data_to_sign()[0];
    let expected = Error::AlgorithmWithoutDigest {
        algorithm: SignatureAlgorithm::Ed25519,
    };
    assert_eq!(data.digest().unwrap_err(), expected);
    assert_eq!(data.digest_info().unwrap_err(), expected);
}

#[test]
fn ed25519_does_not_fit_another_key() {
    let error = jades::sign(
        Payload::Attached(PAYLOAD),
        Serialization::Compact,
        &common::certificate("signer-ecdsa"),
        SignatureAlgorithm::Ed25519,
        SigningTime::from_unix_seconds(TIME).unwrap(),
        &Options::default(),
    )
    .unwrap_err();
    assert_eq!(
        error,
        Error::AlgorithmMismatch {
            algorithm: SignatureAlgorithm::Ed25519,
            key: "EC".to_owned()
        }
    );
}
