//! The countersignatures of `tests/jades/cases-countersign.tsv`, made by rades over its own JWS
//! and DSS's, those DSS cannot build and tampered copies; `oracles/dss` validates and compares
//! them.

use crate::common;

use base64ct::{Base64UrlUnpadded, Encoding as _};
use rades::cades::SignerPath;
use rades::jades::Jws;
use rades::{DigestAlgorithm, SignatureAlgorithm, SigningTime};

/// 2026-10-21T12:00:00Z, within the test signers' validity.
const TIME: u64 = 1_792_584_000;
const ES256: SignatureAlgorithm = SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256);

/// Each JWS DSS countersigns too, its last signature, with the detached content of the JWS.
const COMPARED: [(&str, &str); 5] = [
    ("flattened-rs256", "-"),
    ("general-rs256", "-"),
    ("general-detached-rs256", "hello.txt"),
    ("cosign-general-rs256-es256", "-"),
    ("dss-flattened-sigd-uri-hash-rs256", "data.bin"),
];

fn file(base: &str) -> String {
    if base.starts_with("compact") {
        format!("{base}.jws")
    } else {
        format!("{base}.json")
    }
}

fn countersign(base: &str, targets: &[SignerPath]) -> Vec<u8> {
    let jws = Jws::open(&common::read(&format!("jades/{}", file(base)))).unwrap();
    let pending = jws
        .countersign(
            targets,
            &common::certificate("signer-ecdsa"),
            ES256,
            SigningTime::from_unix_seconds(TIME).unwrap(),
            &rades::jades::Options::default(),
        )
        .unwrap();
    let values: Vec<_> = pending
        .data_to_sign()
        .iter()
        .map(|data| common::sign_ecdsa("signer-ecdsa", data))
        .collect();
    pending.complete(&values).unwrap()
}

fn assert_listed(file: &str, line: &str) {
    let text = String::from_utf8(common::read(&format!("jades/{file}"))).unwrap();
    assert!(
        text.lines().any(|l| l == line),
        "tests/jades/{file} lacks the line {line:?}"
    );
}

/// The manifest lines of a file in which DSS finds `passed` and `failed` signatures.
fn assert_judged(file: &str, passed: usize, failed: usize, content: &str) {
    let content = if content == "-" {
        String::new()
    } else {
        format!("\t{content}")
    };
    let (indication, levels) = if failed == 0 {
        assert_listed(
            "manifest-countersign.tsv",
            &format!("#dss-signatures {file} {passed} {failed}"),
        );
        ("TOTAL_PASSED".into(), "JAdES-BASELINE-B".into())
    } else {
        let mut indications = vec!["TOTAL_FAILED:HASH_FAILURE"; failed];
        indications.resize(failed + passed, "TOTAL_PASSED");
        (
            indications.join(","),
            vec!["JAdES-BASELINE-B"; failed + passed].join(","),
        )
    };
    assert_listed(
        "manifest-countersign.tsv",
        &format!("{file}\t{indication}\t{levels}{content}"),
    );
}

/// Writes or checks the golden vector of `name`, and that DSS finds every signature of it valid.
fn golden(name: &str, jws: &[u8], content: &str) {
    common::assert_golden(&format!("jades/{name}.json"), jws);
    let opened = Jws::open(jws).unwrap();
    let mut count = 0;
    let mut pending: Vec<&rades::jades::Signature> = opened.signatures().iter().collect();
    while let Some(signature) = pending.pop() {
        count += 1;
        pending.extend(signature.countersignatures());
    }
    assert_judged(&format!("{name}.json"), count, 0, content);
}

#[test]
fn each_countersignature_dss_builds_matches_its_golden_vector() {
    for (base, content) in COMPARED {
        let name = format!("countersign-{base}-es256");
        let last = Jws::open(&common::read(&format!("jades/{}", file(base))))
            .unwrap()
            .signatures()
            .len()
            - 1;
        golden(
            &name,
            &countersign(base, &[SignerPath::signer(last)]),
            content,
        );
        let payload = if content == "-" {
            String::from("-")
        } else {
            format!("{content}:-:{content}")
        };
        assert_listed(
            "cases-countersign.tsv",
            &format!(
                "{name}\tflattened\tB\tdetached\ttrue\tecdsa\tSHA-256\t{TIME}\t{payload}\tcountersign-of={base}"
            ),
        );
    }
}

#[test]
fn the_countersignatures_dss_cannot_build_match_their_golden_vectors() {
    let nested = SignerPath::signer(0).countersignature(0);
    for (name, base, targets) in [
        (
            "countersign-compact-rs256-es256",
            "compact-rs256",
            vec![SignerPath::signer(0)],
        ),
        (
            "countersign-both-cosign-general-rs256-es256-es256",
            "cosign-general-rs256-es256",
            vec![SignerPath::signer(0), SignerPath::signer(1)],
        ),
        (
            "countersign-nested-flattened-rs256-es256-es256",
            "countersign-flattened-rs256-es256",
            vec![nested.clone()],
        ),
        (
            "countersign-nested-dss-general-rsa-countersign-es256",
            "dss-general-rsa-countersign",
            vec![nested],
        ),
    ] {
        golden(name, &countersign(base, &targets), "-");
    }
}

#[test]
fn a_tampered_csig_or_component_fails_alone() {
    let name = "countersign-flattened-rs256-es256";
    let jws = String::from_utf8(common::read(&format!("jades/{name}.json"))).unwrap();
    let opened = Jws::open(jws.as_bytes()).unwrap();
    let component = opened.signatures()[0].components()[0].json().to_vec();
    let text = String::from_utf8(component.clone()).unwrap();
    let countersignature = &opened.signatures()[0].countersignatures()[0];
    let value = Base64UrlUnpadded::encode_string(countersignature.signature_value());
    let mut flipped = countersignature.signature_value().to_vec();
    flipped[0] ^= 1;
    let protected = Base64UrlUnpadded::encode_string(countersignature.protected_header());
    let later = String::from_utf8(countersignature.protected_header().to_vec())
        .unwrap()
        .replacen(
            &format!("\"iat\":{TIME}"),
            &format!("\"iat\":{}", TIME + 1),
            1,
        );
    let encoded = Base64UrlUnpadded::encode_string(&component);
    for (suffix, from, to) in [
        ("csig", value, Base64UrlUnpadded::encode_string(&flipped)),
        (
            "etsiu",
            protected,
            Base64UrlUnpadded::encode_string(later.as_bytes()),
        ),
    ] {
        let tampered = jws.replacen(
            &encoded,
            &Base64UrlUnpadded::encode_string(text.replacen(&from, &to, 1).as_bytes()),
            1,
        );
        assert_ne!(tampered, jws);
        let file = format!("{name}-tampered-{suffix}.json");
        common::assert_golden(&format!("jades/{file}"), tampered.as_bytes());
        assert_judged(&file, 1, 1, "-");
    }
}

#[test]
fn the_countersignatures_of_dss_are_judged_too() {
    for file in [
        "dss-general-rsa-countersign.json",
        "dss-flattened-pss-countersign.json",
    ] {
        assert_judged(file, 2, 0, "-");
    }
}
