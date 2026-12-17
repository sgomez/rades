//! XAdES B-B golden vectors; `oracles/dss` validates them and signs the same cases to compare.

mod common;

use rades::xades::{self, Canonicalization, Options};
use rades::{DataToSign, DigestAlgorithm, SignatureAlgorithm, SignatureValue, SigningTime};

/// 2026-10-21T12:00:00Z, within the test signers' validity.
const SIGNING_TIME: u64 = 1_792_584_000;
const RSA_SHA256: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);
const DIGESTS: [(DigestAlgorithm, &str); 6] = [
    (DigestAlgorithm::Sha256, "sha256"),
    (DigestAlgorithm::Sha384, "sha384"),
    (DigestAlgorithm::Sha512, "sha512"),
    (DigestAlgorithm::Sha3_256, "sha3-256"),
    (DigestAlgorithm::Sha3_384, "sha3-384"),
    (DigestAlgorithm::Sha3_512, "sha3-512"),
];

type Scheme = fn(DigestAlgorithm) -> SignatureAlgorithm;

fn value(algorithm: SignatureAlgorithm, data: &DataToSign) -> SignatureValue {
    match algorithm {
        SignatureAlgorithm::RsaPkcs1v15(_) => common::sign_rsa_pkcs1("signer-rsa", data),
        SignatureAlgorithm::RsaPss(_) => common::sign_rsa_pss("signer-rsa", data),
        _ => common::sign_ecdsa("signer-ecdsa", data),
    }
}

fn enveloping(
    name: &str,
    content: &[u8],
    mime_type: &str,
    algorithm: SignatureAlgorithm,
    options: &Options,
) -> Vec<u8> {
    let signer = match algorithm {
        SignatureAlgorithm::Ecdsa(_) => "signer-ecdsa",
        _ => "signer-rsa",
    };
    let pending = xades::sign_enveloping(
        content,
        mime_type,
        &common::certificate(signer),
        algorithm,
        SigningTime::from_unix_seconds(SIGNING_TIME).unwrap(),
        options,
    )
    .unwrap();
    let value = value(algorithm, &pending.data_to_sign()[0]);
    let signature = pending.complete(&[value]).unwrap();
    common::assert_golden(&format!("xades/{name}.xml"), &signature);
    signature
}

fn hello() -> Vec<u8> {
    common::read("xades/hello.txt")
}

#[test]
fn each_algorithm_matches_its_golden_vector() {
    let schemes: [(&str, Scheme); 3] = [
        ("rsa", SignatureAlgorithm::RsaPkcs1v15),
        ("pss", SignatureAlgorithm::RsaPss),
        ("ecdsa", SignatureAlgorithm::Ecdsa),
    ];
    for (scheme, algorithm) in schemes {
        for (digest, name) in DIGESTS {
            if scheme == "rsa" && name.starts_with("sha3-") {
                continue;
            }
            let name = format!("enveloping-{scheme}-{name}");
            enveloping(
                &name,
                &hello(),
                "text/plain",
                algorithm(digest),
                &Options::default(),
            );
        }
    }
}

#[test]
fn binary_content_matches_its_golden_vector() {
    let content: Vec<u8> = (0..=255).collect();
    enveloping(
        "enveloping-binary",
        &content,
        "application/octet-stream",
        RSA_SHA256,
        &Options::default(),
    );
}

#[test]
fn each_signature_canonicalization_matches_its_golden_vector() {
    for (c14n, name) in [
        (Canonicalization::Inclusive10, "c14n10"),
        (Canonicalization::Inclusive11, "c14n11"),
    ] {
        let options = Options::default().signature_canonicalization(c14n);
        enveloping(
            &format!("enveloping-{name}"),
            &hello(),
            "text/plain",
            RSA_SHA256,
            &options,
        );
    }
}

#[test]
fn tampered_copies_match_their_golden_vectors() {
    let signature = enveloping(
        "enveloping-rsa-sha256",
        &hello(),
        "text/plain",
        RSA_SHA256,
        &Options::default(),
    );
    // "Hello" becomes "Jello" in the base64 of the content.
    let content = common::replace(&signature, b">SGVsbG8s", b">SmVsbG8s");
    common::assert_golden("xades/enveloping-tampered-content.xml", &content);
    let properties = common::replace(&signature, b"T12:00:00Z<", b"T13:00:00Z<");
    common::assert_golden("xades/enveloping-tampered-properties.xml", &properties);
}
