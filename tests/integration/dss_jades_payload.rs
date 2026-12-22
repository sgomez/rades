//! The detached and `b64:false` cases of `tests/jades/cases-payload.tsv`, signed by rades, and
//! their tampered copies; `oracles/dss` validates and compares them.

use crate::common;

use base64ct::{Base64UrlUnpadded, Encoding as _};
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

/// Each form of payload with its name, `packaging` and `b64` in `cases-payload.tsv`.
const FORMS: [(&str, &str, bool, bool); 3] = [
    ("detached", "detached", true, false),
    ("unencoded", "attached", false, true),
    ("unencoded-detached", "detached", false, true),
];

/// The file a case signs: DSS reads a compact JWS only if its unencoded payload is base64url text.
fn file(serialization: Serialization, unencoded: bool, attached: bool) -> &'static str {
    if serialization == Serialization::Compact && unencoded && attached {
        "token.txt"
    } else {
        "hello.txt"
    }
}

fn sign(serialization: Serialization, attached: bool, unencoded: bool) -> Vec<u8> {
    let content = common::read(&format!(
        "jades/{}",
        file(serialization, unencoded, attached)
    ));
    let payload = if attached {
        Payload::Attached(&content)
    } else {
        Payload::Detached(&content)
    };
    let options = if unencoded {
        Options::default().unencoded_payload()
    } else {
        Options::default()
    };
    let pending = jades::sign(
        payload,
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
fn each_payload_form_matches_its_golden_vector() {
    for (serialization, form, extension) in SERIALIZATIONS {
        for (kind, packaging, b64, unencoded) in FORMS {
            let name = format!("{form}-{kind}-rs256");
            let attached = packaging == "attached";
            let jws = sign(serialization, attached, unencoded);
            let payload = file(serialization, unencoded, attached);
            common::assert_golden(&format!("jades/{name}.{extension}"), &jws);
            assert_eq!(b64, !unencoded);
            assert_listed(
                "cases-payload.tsv",
                &format!(
                    "{name}\t{form}\tB\t{packaging}\t{}\trsa\tSHA-256\t{TIME}\t{payload}:-:{payload}\t-",
                    !unencoded
                ),
            );
            let content = if attached { "" } else { "\thello.txt" };
            assert_listed(
                "manifest-payload.tsv",
                &format!("{name}.{extension}\tTOTAL_PASSED\tJAdES-BASELINE-B{content}"),
            );
        }
    }
}

/// `jws` with `from` replaced by `to` once, which DSS has to fail.
fn tampered(
    name: &str,
    extension: &str,
    what: &str,
    jws: &str,
    from: &str,
    to: &str,
    content: &str,
) {
    assert!(jws.contains(from), "{name}: {from}");
    let file = format!("{name}-tampered-{what}.{extension}");
    common::assert_golden(
        &format!("jades/{file}"),
        jws.replacen(from, to, 1).as_bytes(),
    );
    assert_listed(
        "manifest-payload.tsv",
        &format!("{file}\tTOTAL_FAILED:HASH_FAILURE\tJAdES-BASELINE-B{content}"),
    );
}

#[test]
fn tampered_copies_match_their_golden_vectors() {
    for (serialization, form, extension) in SERIALIZATIONS {
        let name = format!("{form}-unencoded-rs256");
        let jws = String::from_utf8(sign(serialization, true, true)).unwrap();
        let (from, to) = if serialization == Serialization::Compact {
            ("HelloJAdES", "HelloJAdEs")
        } else {
            ("Hello, JAdES!", "Hello, JAdES?")
        };
        tampered(&name, extension, "payload", &jws, from, to, "");
        let name = format!("{form}-unencoded-detached-rs256");
        let jws = String::from_utf8(sign(serialization, false, true)).unwrap();
        let protected = jws
            .split(['.', '"'])
            .find(|part| part.starts_with("eyJ"))
            .unwrap()
            .to_owned();
        let header = String::from_utf8(Base64UrlUnpadded::decode_vec(&protected).unwrap()).unwrap();
        let later = header.replacen(
            &format!("\"iat\":{TIME}"),
            &format!("\"iat\":{}", TIME + 1),
            1,
        );
        let later = Base64UrlUnpadded::encode_string(later.as_bytes());
        tampered(
            &name,
            extension,
            "protected",
            &jws,
            &protected,
            &later,
            "\thello.txt",
        );
    }
}
