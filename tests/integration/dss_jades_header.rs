//! The header cases of `tests/jades/cases-header.tsv` (`kid`, `x5t#o`, the chain in `x5c`, `cty`),
//! signed by rades, and their tampered copies; `oracles/dss` validates and compares them.

use crate::common;

use base64ct::{Base64UrlUnpadded, Encoding as _};
use rades::jades::{self, Options, Payload, Serialization};
use rades::{Certificate, DigestAlgorithm, SignatureAlgorithm, SigningTime};

/// 2026-10-21T12:00:00Z, within the test signers' validity.
const TIME: u64 = 1_792_584_000;
const RS256: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);

const SERIALIZATIONS: [(Serialization, &str, &str); 3] = [
    (Serialization::Compact, "compact", "jws"),
    (Serialization::Flattened, "flattened", "json"),
    (Serialization::General, "general", "json"),
];

/// Case, the `options` and `payload` columns, and the text of the protected header to tamper with.
const CASES: [(&str, &str, &str, &str, &str); 5] = [
    (
        "kid",
        "kid",
        "hello.txt:-:hello.txt",
        "\"kid\":\"",
        "\"kid\":\"A",
    ),
    (
        "chain",
        "chain",
        "hello.txt:-:hello.txt",
        "\"iat\":1792584000",
        "\"iat\":1792584001",
    ),
    (
        "cty",
        "-",
        "hello.txt:text/plain:hello.txt",
        "\"text/plain\"",
        "\"text/html\"",
    ),
    (
        "x5t-o-sha384",
        "x5t-o=SHA-384",
        "hello.txt:-:hello.txt",
        "\"iat\":1792584000",
        "\"iat\":1792584001",
    ),
    (
        "x5t-o-sha512",
        "x5t-o=SHA-512",
        "hello.txt:-:hello.txt",
        "\"iat\":1792584000",
        "\"iat\":1792584001",
    ),
];

fn options(case: &str) -> Options {
    match case {
        "kid" => Options::default().key_identifier(),
        "chain" => Options::default().certificate_chain(
            ["intermediate", "root"]
                .map(|name| Certificate::from_der(&common::certificate_der(name)).unwrap()),
        ),
        "cty" => Options::default().content_type("text/plain"),
        "x5t-o-sha384" => Options::default().x5t_o(DigestAlgorithm::Sha384),
        "x5t-o-sha512" => Options::default().x5t_o(DigestAlgorithm::Sha512),
        _ => unreachable!(),
    }
}

fn sign(serialization: Serialization, case: &str) -> Vec<u8> {
    let pending = jades::sign(
        Payload::Attached(&common::read("jades/hello.txt")),
        serialization,
        &common::certificate("signer-rsa"),
        RS256,
        SigningTime::from_unix_seconds(TIME).unwrap(),
        &options(case),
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
    for (case, option, payload, _, _) in CASES {
        for (serialization, form, extension) in SERIALIZATIONS {
            let name = format!("{form}-{case}-rs256");
            common::assert_golden(
                &format!("jades/{name}.{extension}"),
                &sign(serialization, case),
            );
            assert_listed(
                "cases-header.tsv",
                &format!(
                    "{name}\t{form}\tB\tattached\ttrue\trsa\tSHA-256\t{TIME}\t{payload}\t{option}"
                ),
            );
            assert_listed(
                "manifest-header.tsv",
                &format!("{name}.{extension}\tTOTAL_PASSED\tJAdES-BASELINE-B"),
            );
        }
    }
}

#[test]
fn a_tampered_protected_header_matches_its_golden_vector() {
    for (case, _, _, from, to) in CASES {
        for (serialization, form, extension) in SERIALIZATIONS {
            let name = format!("{form}-{case}-rs256");
            let jws = String::from_utf8(sign(serialization, case)).unwrap();
            let protected = jws
                .split(['.', '"'])
                .find(|part| part.starts_with("eyJ"))
                .unwrap();
            let header =
                String::from_utf8(Base64UrlUnpadded::decode_vec(protected).unwrap()).unwrap();
            let other = header.replacen(from, to, 1);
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
            let indication = if case.starts_with("x5t-o") {
                "INDETERMINATE:NO_SIGNING_CERTIFICATE_FOUND"
            } else {
                "TOTAL_FAILED:HASH_FAILURE"
            };
            assert_listed(
                "manifest-header.tsv",
                &format!("{file}\t{indication}\tJAdES-BASELINE-B"),
            );
        }
    }
}
