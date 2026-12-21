//! The `srAts` cases, signed by rades, and their tampered copies; `oracles/dss` validates them
//! through `tests/jades/manifest-roles.tsv`. Those of `tests/jades/cases-roles.tsv` it also builds
//! and compares: DSS writes no certified attributes, so `certified` is judged by the manifest
//! alone.

use crate::common;

use base64ct::{Base64UrlUnpadded, Encoding as _};
use rades::jades::{self, Options, Payload, Serialization};
use rades::{DigestAlgorithm, SignatureAlgorithm, SignerAttributesV2, SigningTime};

/// 2026-10-21T12:00:00Z, within the test signers' validity.
const TIME: u64 = 1_792_584_000;
const RS256: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);

const SERIALIZATIONS: [(Serialization, &str, &str); 3] = [
    (Serialization::Compact, "compact", "jws"),
    (Serialization::Flattened, "flattened", "json"),
    (Serialization::General, "general", "json"),
];

/// `SEQUENCE { SEQUENCE { OCTET STRING "abc" } }`.
const CERTIFIED: [u8; 9] = [0x30, 0x07, 0x30, 0x05, 0x04, 0x03, 0x61, 0x62, 0x63];

struct Case {
    name: &'static str,
    /// The `options` column of `cases-roles.tsv`; none when DSS cannot build the case.
    options: Option<&'static str>,
    attributes: fn() -> SignerAttributesV2,
    /// What the tampered copy changes in the protected header.
    tamper: (&'static str, &'static str),
}

const CASES: [Case; 2] = [
    Case {
        name: "roles",
        options: Some("role=supplier,role=tester"),
        attributes: || SignerAttributesV2::claimed_roles(["supplier", "tester"]),
        tamper: ("supplier", "supplieR"),
    },
    Case {
        name: "certified",
        options: None,
        attributes: || {
            SignerAttributesV2::claimed_roles(Vec::<String>::new())
                .with_certified_attributes(CERTIFIED)
        },
        tamper: ("A2FiYw", "A2FiYQ"),
    },
];

fn sign(serialization: Serialization, case: &Case) -> Vec<u8> {
    let options = Options::default().signer_attributes((case.attributes)());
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

fn listed(file: &str, line: &str) -> bool {
    let text = String::from_utf8(common::read(&format!("jades/{file}"))).unwrap();
    text.lines().any(|l| l == line)
}

#[test]
fn each_case_matches_its_golden_vector() {
    for (serialization, form, extension) in SERIALIZATIONS {
        for case in &CASES {
            let name = format!("{form}-{}-rs256", case.name);
            common::assert_golden(
                &format!("jades/{name}.{extension}"),
                &sign(serialization, case),
            );
            let line = case.options.map(|options| {
                format!(
                    "{name}\t{form}\tB\tattached\ttrue\trsa\tSHA-256\t{TIME}\thello.txt:-:hello.txt\t{options}"
                )
            });
            if let Some(line) = line {
                assert!(
                    listed("cases-roles.tsv", &line),
                    "tests/jades/cases-roles.tsv lacks the line {line:?}"
                );
            }
            let line = format!("{name}.{extension}\tTOTAL_PASSED\tJAdES-BASELINE-B");
            assert!(
                listed("manifest-roles.tsv", &line),
                "tests/jades/manifest-roles.tsv lacks the line {line:?}"
            );
        }
    }
}

#[test]
fn a_tampered_srats_matches_its_golden_vector() {
    for (serialization, form, extension) in SERIALIZATIONS {
        for case in &CASES {
            let name = format!("{form}-{}-rs256", case.name);
            let jws = String::from_utf8(sign(serialization, case)).unwrap();
            let protected = jws
                .split(['.', '"'])
                .find(|part| part.starts_with("eyJ"))
                .unwrap();
            let header =
                String::from_utf8(Base64UrlUnpadded::decode_vec(protected).unwrap()).unwrap();
            let other = header.replacen(case.tamper.0, case.tamper.1, 1);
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
            let line = format!("{file}\tTOTAL_FAILED:HASH_FAILURE\tJAdES-BASELINE-B");
            assert!(
                listed("manifest-roles.tsv", &line),
                "tests/jades/manifest-roles.tsv lacks the line {line:?}"
            );
        }
    }
}
