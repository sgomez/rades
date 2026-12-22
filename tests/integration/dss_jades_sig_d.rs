//! The `sigD` cases of `tests/jades/cases-sig-d.tsv`, signed by rades, and their tampered
//! copies; `oracles/dss` validates and compares them.

use crate::common;

use rades::jades::{self, Mechanism, Options, Payload, Reference, Serialization};
use rades::{DigestAlgorithm, SignatureAlgorithm, SigningTime};

/// 2026-10-21T12:00:00Z, within the test signers' validity.
const TIME: u64 = 1_792_584_000;
const RS256: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);

const SERIALIZATIONS: [(Serialization, &str, &str); 3] = [
    (Serialization::Compact, "compact", "jws"),
    (Serialization::Flattened, "flattened", "json"),
    (Serialization::General, "general", "json"),
];

/// Each kind with its name, `packaging`, mechanism and whether the payload is unencoded.
const KINDS: [(&str, &str, Mechanism, bool); 4] = [
    ("uri", "object-id-by-uri", Mechanism::ObjectIdByUri, false),
    (
        "uri-hash",
        "object-id-by-uri-hash",
        Mechanism::ObjectIdByUriHash,
        false,
    ),
    (
        "uri-unencoded",
        "object-id-by-uri",
        Mechanism::ObjectIdByUri,
        true,
    ),
    (
        "uri-hash-unencoded",
        "object-id-by-uri-hash",
        Mechanism::ObjectIdByUriHash,
        true,
    ),
];

const DOCUMENTS: &str = "hello.txt:-:hello.txt|second.txt:-:second.txt";

fn sign(
    signer: &str,
    algorithm: SignatureAlgorithm,
    serialization: Serialization,
    mechanism: Mechanism,
    unencoded: bool,
) -> Vec<u8> {
    let first = common::read("jades/hello.txt");
    let second = common::read("jades/second.txt");
    let references = [
        Reference::new("hello.txt", &first),
        Reference::new("second.txt", &second),
    ];
    let options = if unencoded {
        Options::default().unencoded_payload()
    } else {
        Options::default()
    };
    let pending = jades::sign(
        Payload::References {
            mechanism,
            references: &references,
        },
        serialization,
        &common::certificate(signer),
        algorithm,
        SigningTime::from_unix_seconds(TIME).unwrap(),
        &options,
    )
    .unwrap();
    let data = &pending.data_to_sign()[0];
    let value = match algorithm {
        SignatureAlgorithm::Ed25519 => common::sign_ed25519(signer, data),
        _ => common::sign_rsa_pkcs1(signer, data),
    };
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
fn each_sig_d_case_matches_its_golden_vector() {
    for (serialization, form, extension) in SERIALIZATIONS {
        for (kind, packaging, mechanism, unencoded) in KINDS {
            let name = format!("{form}-sigd-{kind}-rs256");
            let jws = sign("signer-rsa", RS256, serialization, mechanism, unencoded);
            common::assert_golden(&format!("jades/{name}.{extension}"), &jws);
            assert_listed(
                "cases-sig-d.tsv",
                &format!(
                    "{name}\t{form}\tB\t{packaging}\t{}\trsa\tSHA-256\t{TIME}\t{DOCUMENTS}\t-",
                    !unencoded
                ),
            );
            assert_listed(
                "manifest-sig-d.tsv",
                &format!(
                    "{name}.{extension}\tTOTAL_PASSED\tJAdES-BASELINE-B\thello.txt,second.txt"
                ),
            );
        }
    }
}

#[test]
fn ed25519_hashes_the_documents_with_sha512() {
    let jws = sign(
        "signer-ed25519",
        SignatureAlgorithm::Ed25519,
        Serialization::Flattened,
        Mechanism::ObjectIdByUriHash,
        false,
    );
    let name = "flattened-sigd-uri-hash-ed25519";
    common::assert_golden(&format!("jades/{name}.json"), &jws);
    assert_listed(
        "cases-sig-d.tsv",
        &format!(
            "{name}\tflattened\tB\tobject-id-by-uri-hash\ttrue\ted25519\tSHA-512\t{TIME}\t{DOCUMENTS}\t-"
        ),
    );
    assert_listed(
        "manifest-sig-d.tsv",
        &format!("{name}.json\tTOTAL_PASSED\tJAdES-BASELINE-B\thello.txt,second.txt"),
    );
}

#[test]
fn a_tampered_document_copy_fails_each_kind() {
    for (kind, _, _, _) in KINDS {
        assert_listed(
            "manifest-sig-d.tsv",
            &format!(
                "general-sigd-{kind}-rs256.json\tTOTAL_FAILED:HASH_FAILURE\tJAdES-BASELINE-B\thello.txt,tampered/second.txt"
            ),
        );
    }
    assert_ne!(
        common::read("jades/second.txt"),
        common::read("jades/tampered/second.txt")
    );
}
