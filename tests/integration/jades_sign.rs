//! `jades::sign` over an attached payload: the JWS of each serialization and algorithm.

use crate::common;

use base64ct::{Base64, Base64UrlUnpadded, Encoding as _};
use rades::jades::{self, Options, Payload, PendingSignature, Serialization};
use rades::{DataToSign, DigestAlgorithm, Error, SignatureAlgorithm, SignatureValue, SigningTime};
use sha2::Digest as _;

const PAYLOAD: &[u8] = b"Hello, JAdES!\n";
/// 2026-10-21T12:00:00Z, within the test signers' validity.
const TIME: u64 = 1_792_584_000;
const RS256: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);

fn b64url(bytes: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(bytes)
}

fn pending(
    serialization: Serialization,
    signer: &str,
    algorithm: SignatureAlgorithm,
) -> Result<PendingSignature, Error> {
    jades::sign(
        Payload::Attached(PAYLOAD),
        serialization,
        &common::certificate(signer),
        algorithm,
        SigningTime::from_unix_seconds(TIME).unwrap(),
        &Options::default(),
    )
}

/// What the key gives: PKCS#1 or PSS bytes, or a DER `ECDSA-Sig-Value`.
fn key_bytes(signer: &str, data: &DataToSign) -> Vec<u8> {
    match data.algorithm() {
        SignatureAlgorithm::RsaPkcs1v15(_) => common::sign_rsa_pkcs1_bytes(signer, data),
        SignatureAlgorithm::RsaPss(_) => common::sign_rsa_pss_bytes(signer, data),
        _ => common::sign_ecdsa_der(signer, data),
    }
}

/// The protected header of `signer` under `alg`, as TS 119 182-1 V1.2.1 and CIR 2026/248 ask.
fn expected_header(signer: &str, alg: &str) -> String {
    let der = common::certificate_der(signer);
    format!(
        r#"{{"alg":"{alg}","iat":{TIME},"x5t#S256":"{}","x5c":["{}"]}}"#,
        b64url(&sha2::Sha256::digest(&der)),
        Base64::encode_string(&der)
    )
}

#[test]
fn compact_carries_the_protected_header_and_the_payload() {
    let pending = pending(Serialization::Compact, "signer-rsa", RS256).unwrap();
    let protected = b64url(expected_header("signer-rsa", "RS256").as_bytes());
    let input = format!("{protected}.{}", b64url(PAYLOAD));
    let data = &pending.data_to_sign()[0].clone();
    assert_eq!(data.bytes(), input.as_bytes());
    let value = key_bytes("signer-rsa", data);
    let signature = b64url(&value);
    let jws = pending.complete(&[SignatureValue::new(value)]).unwrap();
    assert_eq!(
        String::from_utf8(jws).unwrap(),
        format!("{input}.{signature}")
    );
}

/// The JWS of `signer` under `algorithm`, and the signing input and signature value it carries.
fn signed(
    serialization: Serialization,
    signer: &str,
    algorithm: SignatureAlgorithm,
) -> (String, String, Vec<u8>) {
    let pending = pending(serialization, signer, algorithm).unwrap();
    let data = pending.data_to_sign()[0].clone();
    let value = key_bytes(signer, &data);
    let jws = pending
        .complete(&[SignatureValue::new(value.clone())])
        .unwrap();
    let input = String::from_utf8(data.bytes().to_vec()).unwrap();
    (String::from_utf8(jws).unwrap(), input, value)
}

#[test]
fn flattened_holds_payload_protected_and_signature() {
    let (jws, input, value) = signed(Serialization::Flattened, "signer-rsa", RS256);
    let (protected, payload) = input.split_once('.').unwrap();
    assert_eq!(
        jws,
        format!(
            r#"{{"payload":"{payload}","protected":"{protected}","signature":"{}"}}"#,
            b64url(&value)
        )
    );
}

#[test]
fn general_holds_the_signature_in_an_array() {
    let (jws, input, value) = signed(Serialization::General, "signer-rsa", RS256);
    let (protected, payload) = input.split_once('.').unwrap();
    assert_eq!(
        jws,
        format!(
            r#"{{"payload":"{payload}","signatures":[{{"protected":"{protected}","signature":"{}"}}]}}"#,
            b64url(&value)
        )
    );
}

#[test]
fn each_algorithm_writes_its_identifier() {
    use DigestAlgorithm::{Sha256, Sha384, Sha512};
    use SignatureAlgorithm::{Ecdsa, RsaPkcs1v15, RsaPss};
    for (signer, algorithm, alg) in [
        ("signer-rsa", RsaPkcs1v15(Sha256), "RS256"),
        ("signer-rsa", RsaPkcs1v15(Sha384), "RS384"),
        ("signer-rsa", RsaPkcs1v15(Sha512), "RS512"),
        ("signer-rsa", RsaPss(Sha256), "PS256"),
        ("signer-rsa", RsaPss(Sha384), "PS384"),
        ("signer-rsa", RsaPss(Sha512), "PS512"),
        ("signer-ecdsa", Ecdsa(Sha256), "ES256"),
        ("signer-ecdsa-p384", Ecdsa(Sha384), "ES384"),
        ("signer-ecdsa-p521", Ecdsa(Sha512), "ES512"),
    ] {
        let (_, input, _) = signed(Serialization::Compact, signer, algorithm);
        let protected = b64url(expected_header(signer, alg).as_bytes());
        assert_eq!(input, format!("{protected}.{}", b64url(PAYLOAD)), "{alg}");
    }
}

#[test]
fn rsa_values_are_written_as_the_key_gives_them() {
    let pss = SignatureAlgorithm::RsaPss(DigestAlgorithm::Sha384);
    let (jws, _, value) = signed(Serialization::Compact, "signer-rsa", pss);
    assert!(jws.ends_with(&format!(".{}", b64url(&value))));
}

#[test]
fn ecdsa_values_are_written_as_r_and_s_of_the_curve_length() {
    use DigestAlgorithm::{Sha256, Sha384, Sha512};
    for (signer, digest, half) in [
        ("signer-ecdsa", Sha256, 32),
        ("signer-ecdsa-p384", Sha384, 48),
        ("signer-ecdsa-p521", Sha512, 66),
    ] {
        let (jws, _, der) = signed(
            Serialization::Compact,
            signer,
            SignatureAlgorithm::Ecdsa(digest),
        );
        let signature = jws.rsplit('.').next().unwrap();
        let raw = Base64UrlUnpadded::decode_vec(signature).unwrap();
        assert_eq!(raw.len(), 2 * half, "{signer}");
        assert_eq!(der_of_raw(&raw), der, "{signer}");
    }
}

/// The DER `ECDSA-Sig-Value` of `R ‖ S`.
fn der_of_raw(raw: &[u8]) -> Vec<u8> {
    let integer = |half: &[u8]| {
        let trimmed: Vec<u8> = half.iter().copied().skip_while(|b| *b == 0).collect();
        let value = if trimmed[0] & 0x80 == 0 {
            trimmed
        } else {
            [&[0][..], &trimmed].concat()
        };
        common::der_tlv(0x02, &value)
    };
    let (r, s) = raw.split_at(raw.len() / 2);
    common::der_tlv(0x30, &[integer(r), integer(s)].concat())
}

#[test]
fn an_ecdsa_identifier_of_another_curve_is_refused() {
    use DigestAlgorithm::{Sha256, Sha384, Sha512};
    for (signer, digest, identifier, curve) in [
        ("signer-ecdsa", Sha384, "ES384", "P-256"),
        ("signer-ecdsa-p384", Sha512, "ES512", "P-384"),
        ("signer-ecdsa-p521", Sha256, "ES256", "P-521"),
    ] {
        let error = pending(
            Serialization::Compact,
            signer,
            SignatureAlgorithm::Ecdsa(digest),
        )
        .unwrap_err();
        assert_eq!(error, Error::JwsCurveMismatch { identifier, curve });
    }
}

#[test]
fn an_algorithm_without_identifier_is_refused() {
    let algorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha3_256);
    let error = pending(Serialization::Flattened, "signer-rsa", algorithm).unwrap_err();
    assert_eq!(error, Error::NoJwsAlgorithm { algorithm });
}

#[test]
fn an_algorithm_that_does_not_fit_the_key_is_refused() {
    let error = pending(Serialization::General, "signer-ecdsa", RS256).unwrap_err();
    assert!(
        matches!(error, Error::AlgorithmMismatch { .. }),
        "{error:?}"
    );
}

#[test]
fn one_signature_value_is_taken() {
    let pending = pending(Serialization::Compact, "signer-rsa", RS256).unwrap();
    let error = pending.clone().complete(&[]).unwrap_err();
    assert_eq!(
        error,
        Error::SignatureValueCount {
            expected: 1,
            actual: 0
        }
    );
    let short = SignatureValue::new(vec![1; 10]);
    let error = pending.complete(&[short]).unwrap_err();
    assert!(
        matches!(error, Error::SignatureValueLength { actual: 10, .. }),
        "{error:?}"
    );
}

#[test]
fn a_malformed_ecdsa_value_is_refused() {
    let algorithm = SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256);
    let pending = pending(Serialization::Flattened, "signer-ecdsa", algorithm).unwrap();
    let error = pending
        .complete(&[SignatureValue::new(vec![0x30, 0])])
        .unwrap_err();
    assert!(
        matches!(error, Error::InvalidEcdsaSignature(_)),
        "{error:?}"
    );
}

#[test]
fn the_same_inputs_give_the_same_bytes() {
    let ecdsa = SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256);
    for serialization in [
        Serialization::Compact,
        Serialization::Flattened,
        Serialization::General,
    ] {
        assert_eq!(
            signed(serialization, "signer-ecdsa", ecdsa),
            signed(serialization, "signer-ecdsa", ecdsa)
        );
    }
}
