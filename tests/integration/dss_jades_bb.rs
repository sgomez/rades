//! The B-B cases of `tests/jades/cases.tsv` over an attached payload, signed by rades, and their
//! tampered copies; `oracles/dss` validates and compares them.

use crate::common;

use base64ct::{Base64UrlUnpadded, Encoding as _};
use rades::jades::{self, Options, Payload, Serialization};
use rades::{DataToSign, DigestAlgorithm, SignatureAlgorithm, SignatureValue, SigningTime};

/// 2026-10-21T12:00:00Z, within the test signers' validity.
const TIME: u64 = 1_792_584_000;

/// Each serialization with the extension of its file.
const SERIALIZATIONS: [(Serialization, &str, &str); 3] = [
    (Serialization::Compact, "compact", "jws"),
    (Serialization::Flattened, "flattened", "json"),
    (Serialization::General, "general", "json"),
];

/// Each JWS algorithm with its `cases.tsv` signer and digest.
fn algorithms() -> [(&'static str, &'static str, &'static str, SignatureAlgorithm); 10] {
    use DigestAlgorithm::{Sha256, Sha384, Sha512};
    use SignatureAlgorithm::{Ecdsa, Ed25519, RsaPkcs1v15, RsaPss};
    [
        ("rs256", "rsa", "SHA-256", RsaPkcs1v15(Sha256)),
        ("rs384", "rsa", "SHA-384", RsaPkcs1v15(Sha384)),
        ("rs512", "rsa", "SHA-512", RsaPkcs1v15(Sha512)),
        ("ps256", "rsa-pss", "SHA-256", RsaPss(Sha256)),
        ("ps384", "rsa-pss", "SHA-384", RsaPss(Sha384)),
        ("ps512", "rsa-pss", "SHA-512", RsaPss(Sha512)),
        ("es256", "ecdsa", "SHA-256", Ecdsa(Sha256)),
        ("es384", "ecdsa-p384", "SHA-384", Ecdsa(Sha384)),
        ("es512", "ecdsa-p521", "SHA-512", Ecdsa(Sha512)),
        ("ed25519", "ed25519", "SHA-512", Ed25519),
    ]
}

fn value(signer: &str, data: &DataToSign) -> SignatureValue {
    let key = format!("signer-{}", signer.trim_end_matches("-pss"));
    match data.algorithm() {
        SignatureAlgorithm::RsaPkcs1v15(_) => common::sign_rsa_pkcs1(&key, data),
        SignatureAlgorithm::RsaPss(_) => common::sign_rsa_pss(&key, data),
        SignatureAlgorithm::Ed25519 => common::sign_ed25519(&key, data),
        _ => common::sign_ecdsa(&key, data),
    }
}

fn sign(serialization: Serialization, signer: &str, algorithm: SignatureAlgorithm) -> Vec<u8> {
    let key = format!("signer-{}", signer.trim_end_matches("-pss"));
    let pending = jades::sign(
        Payload::Attached(&common::read("jades/hello.txt")),
        serialization,
        &common::certificate(&key),
        algorithm,
        SigningTime::from_unix_seconds(TIME).unwrap(),
        &Options::default(),
    )
    .unwrap();
    let value = value(signer, &pending.data_to_sign()[0]);
    pending.complete(&[value]).unwrap()
}

fn assert_listed(file: &str, line: &str) {
    let text = String::from_utf8(common::read(&format!("jades/{file}"))).unwrap();
    assert!(
        text.lines().any(|l| l == line),
        "tests/jades/{file} lacks the line {line:?}"
    );
}

#[test]
fn each_serialization_and_algorithm_matches_its_golden_vector() {
    for (serialization, form, extension) in SERIALIZATIONS {
        for (alg, signer, digest, algorithm) in algorithms() {
            let name = format!("{form}-{alg}");
            let jws = sign(serialization, signer, algorithm);
            common::assert_golden(&format!("jades/{name}.{extension}"), &jws);
            assert_listed(
                "cases.tsv",
                &format!(
                    "{name}\t{form}\tB\tattached\ttrue\t{signer}\t{digest}\t{TIME}\thello.txt:-:hello.txt\t-"
                ),
            );
            assert_listed(
                "manifest.tsv",
                &format!("{name}.{extension}\tTOTAL_PASSED\tJAdES-BASELINE-B"),
            );
        }
    }
}

fn b64url(bytes: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(bytes)
}

/// `jws` with the base64url `from` replaced by `to` once, which DSS has to fail.
fn tampered(name: &str, extension: &str, what: &str, jws: &str, from: &str, to: &str) {
    assert!(jws.contains(from));
    let file = format!("{name}-tampered-{what}.{extension}");
    common::assert_golden(
        &format!("jades/{file}"),
        jws.replacen(from, to, 1).as_bytes(),
    );
    assert_listed(
        "manifest.tsv",
        &format!("{file}\tTOTAL_FAILED:HASH_FAILURE\tJAdES-BASELINE-B"),
    );
}

#[test]
fn tampered_copies_match_their_golden_vectors() {
    let rs256 = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);
    for (serialization, form, extension) in SERIALIZATIONS {
        let name = format!("{form}-rs256");
        let jws = String::from_utf8(sign(serialization, "rsa", rs256)).unwrap();
        let compact = sign(Serialization::Compact, "rsa", rs256);
        let compact = String::from_utf8(compact).unwrap();
        let mut parts = compact.split('.');
        let (protected, payload) = (parts.next().unwrap(), parts.next().unwrap());
        let header = Base64UrlUnpadded::decode_vec(protected).unwrap();
        let header = String::from_utf8(header).unwrap();
        let later = header.replacen(
            &format!("\"iat\":{TIME}"),
            &format!("\"iat\":{}", TIME + 1),
            1,
        );
        tampered(
            name.as_str(),
            extension,
            "protected",
            &jws,
            protected,
            &b64url(later.as_bytes()),
        );
        let other = b64url(b"Hello, JAdES?\n");
        tampered(name.as_str(), extension, "payload", &jws, payload, &other);
    }
}
