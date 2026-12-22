//! The `srCms` cases of `tests/jades/cases-commitment.tsv`, signed by rades, and their tampered
//! copies; `oracles/dss` validates and compares them.

use crate::common;

use base64ct::{Base64UrlUnpadded, Encoding as _};
use rades::jades::{self, Options, Payload, Serialization};
use rades::{
    CommitmentType, CommitmentTypeIndication, DigestAlgorithm, SignatureAlgorithm, SigningTime,
};

/// 2026-10-21T12:00:00Z, within the test signers' validity.
const TIME: u64 = 1_792_584_000;
const RS256: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);

const SERIALIZATIONS: [(Serialization, &str, &str); 3] = [
    (Serialization::Compact, "compact", "jws"),
    (Serialization::Flattened, "flattened", "json"),
    (Serialization::General, "general", "json"),
];

/// Each case with its `commitment=` options in `cases-commitment.tsv`.
const CASES: [(&str, &[(&str, CommitmentType)]); 2] = [
    (
        "commitment",
        &[("proof-of-origin", CommitmentType::ProofOfOrigin)],
    ),
    (
        "commitments",
        &[
            ("proof-of-origin", CommitmentType::ProofOfOrigin),
            ("proof-of-approval", CommitmentType::ProofOfApproval),
        ],
    ),
];

fn sign(serialization: Serialization, commitments: &[(&str, CommitmentType)]) -> Vec<u8> {
    let options = commitments
        .iter()
        .fold(Options::default(), |options, (_, kind)| {
            options.commitment(CommitmentTypeIndication::new(kind.clone()))
        });
    let pending = jades::sign(
        Payload::Attached(&common::read("jades/hello.txt")),
        serialization,
        &common::certificate("signer-rsa"),
        RS256,
        SigningTime::from_unix_seconds(TIME).unwrap(),
        &options,
    )
    .unwrap();
    let value = common::sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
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
fn each_case_matches_its_golden_vector() {
    for (serialization, form, extension) in SERIALIZATIONS {
        for (kind, commitments) in CASES {
            let name = format!("{form}-{kind}-rs256");
            common::assert_golden(
                &format!("jades/{name}.{extension}"),
                &sign(serialization, commitments),
            );
            let options = commitments
                .iter()
                .map(|(option, _)| format!("commitment={option}"))
                .collect::<Vec<_>>()
                .join(",");
            assert_listed(
                "cases-commitment.tsv",
                &format!(
                    "{name}\t{form}\tB\tattached\ttrue\trsa\tSHA-256\t{TIME}\thello.txt:-:hello.txt\t{options}"
                ),
            );
            assert_listed(
                "manifest-commitment.tsv",
                &format!("{name}.{extension}\tTOTAL_PASSED\tJAdES-BASELINE-B"),
            );
        }
    }
}

#[test]
fn a_tampered_srcms_matches_its_golden_vector() {
    for (serialization, form, extension) in SERIALIZATIONS {
        let name = format!("{form}-commitment-rs256");
        let jws = String::from_utf8(sign(serialization, CASES[0].1)).unwrap();
        let protected = jws
            .split(['.', '"'])
            .find(|part| part.starts_with("eyJ"))
            .unwrap();
        let header = String::from_utf8(Base64UrlUnpadded::decode_vec(protected).unwrap()).unwrap();
        let other = header.replacen("#ProofOfOrigin", "#ProofOfOrigiN", 1);
        assert_ne!(header, other);
        let file = format!("{name}-tampered-protected.{extension}");
        common::assert_golden(
            &format!("jades/{file}"),
            jws.replacen(
                protected,
                &Base64UrlUnpadded::encode_string(other.as_bytes()),
                1,
            )
            .as_bytes(),
        );
        assert_listed(
            "manifest-commitment.tsv",
            &format!("{file}\tTOTAL_FAILED:HASH_FAILURE\tJAdES-BASELINE-B"),
        );
    }
}
