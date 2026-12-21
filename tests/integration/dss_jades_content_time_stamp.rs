//! The `adoTst` cases of `tests/jades/cases-content-time-stamp.tsv`, signed by rades, and their
//! tampered copies; `oracles/dss` validates and compares them.

use crate::common;

use base64ct::{Base64UrlUnpadded, Encoding as _};
use common::FixedRng;
use common::tsa::token;
use rades::jades::{self, Options, Payload, Serialization};
use rades::{DigestAlgorithm, SignatureAlgorithm, SigningTime};

/// 2026-10-21T12:00:00Z, within the test signers' validity.
const TIME: u64 = 1_792_584_000;
const RS256: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);

const SERIALIZATIONS: [(Serialization, &str, &str); 3] = [
    (Serialization::Compact, "compact", "jws"),
    (Serialization::Flattened, "flattened", "json"),
    (Serialization::General, "general", "json"),
];

fn sign(serialization: Serialization) -> Vec<u8> {
    let content = common::read("jades/hello.txt");
    let request = jades::content_time_stamp_request(
        Payload::Attached(&content),
        &Options::default(),
        DigestAlgorithm::Sha256,
        None,
        &mut FixedRng(0x91),
    )
    .unwrap();
    let options = Options::default().content_time_stamp(token("bt-jades-ct", &request));
    let pending = jades::sign(
        Payload::Attached(&content),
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
        let name = format!("{form}-content-time-stamp-rs256");
        common::assert_golden(&format!("jades/{name}.{extension}"), &sign(serialization));
        assert_listed(
            "cases-content-time-stamp.tsv",
            &format!(
                "{name}\t{form}\tB\tattached\ttrue\trsa\tSHA-256\t{TIME}\thello.txt:-:hello.txt\tcontent-time-stamp"
            ),
        );
        assert_listed(
            "manifest-content-time-stamp.tsv",
            &format!("{name}.{extension}\tTOTAL_PASSED\tJAdES-BASELINE-B"),
        );
    }
}

#[test]
fn a_tampered_adotst_matches_its_golden_vector() {
    for (serialization, form, extension) in SERIALIZATIONS {
        let name = format!("{form}-content-time-stamp-rs256");
        let jws = String::from_utf8(sign(serialization)).unwrap();
        let protected = jws
            .split(['.', '"'])
            .find(|part| part.starts_with("eyJ"))
            .unwrap();
        let header = String::from_utf8(Base64UrlUnpadded::decode_vec(protected).unwrap()).unwrap();
        let other = header.replacen(
            "\"tstTokens\":[{\"val\":\"M",
            "\"tstTokens\":[{\"val\":\"N",
            1,
        );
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
            "manifest-content-time-stamp.tsv",
            &format!("{file}\tTOTAL_FAILED:HASH_FAILURE\tJAdES-BASELINE-B"),
        );
    }
}
