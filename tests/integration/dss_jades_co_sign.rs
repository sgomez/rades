//! The co-signatures of `tests/jades/cases-co-sign.tsv`, made by rades over its own JWS and over
//! DSS's, and a tampered copy; `oracles/dss` validates and compares them.

use crate::common;

use base64ct::{Base64UrlUnpadded, Encoding as _};
use rades::jades::Jws;
use rades::{DigestAlgorithm, SignatureAlgorithm, SigningTime};

/// 2026-10-21T12:00:00Z, within the test signers' validity.
const TIME: u64 = 1_792_584_000;
const ES256: SignatureAlgorithm = SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256);

/// Each JWS co-signed, with its `packaging`, `b64` and the documents given again, `|`-separated
/// as the `payload` column names them.
const BASES: [(&str, &str, bool, &str); 10] = [
    ("compact-rs256", "attached", true, "hello.txt"),
    ("flattened-rs256", "attached", true, "hello.txt"),
    ("general-rs256", "attached", true, "hello.txt"),
    ("general-detached-rs256", "detached", true, "hello.txt"),
    ("general-unencoded-rs256", "attached", false, "hello.txt"),
    (
        "general-unencoded-detached-rs256",
        "detached",
        false,
        "hello.txt",
    ),
    (
        "general-sigd-uri-rs256",
        "object-id-by-uri",
        true,
        "hello.txt|second.txt",
    ),
    (
        "general-sigd-uri-hash-rs256",
        "object-id-by-uri-hash",
        true,
        "hello.txt|second.txt",
    ),
    ("dss-compact-rs256", "attached", true, "dss-hello.txt"),
    (
        "dss-flattened-sigd-uri-hash-rs256",
        "object-id-by-uri-hash",
        true,
        "data.bin",
    ),
];

fn base_file(base: &str) -> String {
    if base.starts_with("compact") || base == "dss-compact-rs256" {
        format!("{base}.jws")
    } else {
        format!("{base}.json")
    }
}

fn co_sign(base: &str, packaging: &str, documents: &str) -> Vec<u8> {
    let jws = Jws::open(&common::read(&format!("jades/{}", base_file(base)))).unwrap();
    let files: Vec<Vec<u8>> = documents
        .split('|')
        .map(|file| common::read(&format!("jades/{file}")))
        .collect();
    let content: Vec<&[u8]> = if packaging == "attached" {
        Vec::new()
    } else {
        files.iter().map(Vec::as_slice).collect()
    };
    let pending = jws
        .co_sign(
            &content,
            &common::certificate("signer-ecdsa"),
            ES256,
            SigningTime::from_unix_seconds(TIME).unwrap(),
            &rades::jades::Options::default(),
        )
        .unwrap();
    let value = common::sign_ecdsa("signer-ecdsa", &pending.data_to_sign()[0]);
    pending.complete(&[value]).unwrap()
}

fn assert_listed(file: &str, line: &str) {
    let text = String::from_utf8(common::read(&format!("jades/{file}"))).unwrap();
    assert!(
        text.lines().any(|l| l == line),
        "tests/jades/{file} lacks the line {line:?}"
    );
}

/// The `payload` column: each document as `<name>:-:<file>`.
fn payload(documents: &str) -> String {
    documents
        .split('|')
        .map(|file| format!("{file}:-:{file}"))
        .collect::<Vec<_>>()
        .join("|")
}

fn manifest_line(file: &str, indications: &str, packaging: &str, documents: &str) -> String {
    let levels = "JAdES-BASELINE-B,JAdES-BASELINE-B";
    if packaging == "attached" {
        format!("{file}\t{indications}\t{levels}")
    } else {
        format!(
            "{file}\t{indications}\t{levels}\t{}",
            documents.replace('|', ",")
        )
    }
}

#[test]
fn each_co_signature_matches_its_golden_vector() {
    for (base, packaging, b64, documents) in BASES {
        let name = format!("cosign-{base}-es256");
        let jws = co_sign(base, packaging, documents);
        common::assert_golden(&format!("jades/{name}.json"), &jws);
        assert_eq!(Jws::open(&jws).unwrap().signatures().len(), 2);
        assert_listed(
            "cases-co-sign.tsv",
            &format!(
                "{name}\tgeneral\tB\t{packaging}\t{b64}\tecdsa\tSHA-256\t{TIME}\t{}\tcosign-of={base}",
                payload(documents)
            ),
        );
        assert_listed(
            "manifest-co-sign.tsv",
            &manifest_line(
                &format!("{name}.json"),
                "TOTAL_PASSED",
                packaging,
                documents,
            ),
        );
    }
}

#[test]
fn a_tampered_co_signature_fails_alone() {
    let name = "cosign-general-rs256-es256";
    let jws = String::from_utf8(common::read(&format!("jades/{name}.json"))).unwrap();
    let opened = Jws::open(jws.as_bytes()).unwrap();
    let header = opened.signatures()[1].protected_header();
    let protected = Base64UrlUnpadded::encode_string(header);
    let later = String::from_utf8(header.to_vec()).unwrap().replacen(
        &format!("\"iat\":{TIME}"),
        &format!("\"iat\":{}", TIME + 1),
        1,
    );
    let tampered = jws.replacen(
        &protected,
        &Base64UrlUnpadded::encode_string(later.as_bytes()),
        1,
    );
    let file = format!("{name}-tampered-protected.json");
    common::assert_golden(&format!("jades/{file}"), tampered.as_bytes());
    assert_listed(
        "manifest-co-sign.tsv",
        &manifest_line(&file, "TOTAL_FAILED:HASH_FAILURE,TOTAL_PASSED", "attached", ""),
    );
}
