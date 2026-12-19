//! `Jws::signature_time_stamp_request` and `add_signature_time_stamp` (O-11): a `sigTst` over the
//! `signature` string, appended to `etsiU` in its mode, every other byte kept.

use crate::common;

use base64ct::{Base64UrlUnpadded, Encoding as _};
use common::FixedRng;
use common::tsa::{stamp_jws, token};
use rades::cades::SignerPath;
use rades::jades::{self, Defect, Encoding, Jws, Options, Payload, Serialization};
use rades::time_stamp::TimeStampError;
use rades::{DigestAlgorithm, Error, SignatureAlgorithm, SigningTime};
use sha2::Digest as _;

const PAYLOAD: &[u8] = b"Hello, JAdES!\n";
const TIME: u64 = 1_792_584_000;
const RS256: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);
const SHA256: DigestAlgorithm = DigestAlgorithm::Sha256;

fn b64url(bytes: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(bytes)
}

fn sign(serialization: Serialization) -> Vec<u8> {
    let pending = jades::sign(
        Payload::Attached(PAYLOAD),
        serialization,
        &common::certificate("signer-rsa"),
        RS256,
        SigningTime::from_unix_seconds(TIME).unwrap(),
        &Options::default(),
    )
    .unwrap();
    let value = common::sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
    pending.complete(&[value]).unwrap()
}

/// A token over something else: the payload of `jades_content_time_stamp`.
fn other_token() -> rades::time_stamp::TimeStampToken {
    let request = jades::content_time_stamp_request(
        Payload::Attached(PAYLOAD),
        &Options::default(),
        SHA256,
        None,
        &mut FixedRng(0x91),
    )
    .unwrap();
    token("bt-jades-ct", &request)
}

fn name(form: &str) -> String {
    format!("bt-jades-{form}-rs256")
}

#[test]
fn the_request_is_over_the_signature_string() {
    for serialization in [
        Serialization::Compact,
        Serialization::Flattened,
        Serialization::General,
    ] {
        let jws = sign(serialization);
        let opened = Jws::open(&jws).unwrap();
        let request = opened
            .signature_time_stamp_request(&SignerPath::signer(0), SHA256, None, &mut FixedRng(0x91))
            .unwrap();
        let signature = b64url(opened.signatures()[0].signature_value());
        assert!(
            String::from_utf8(jws).unwrap().contains(&signature),
            "{serialization:?}"
        );
        let expected = sha2::Sha256::digest(signature.as_bytes());
        assert!(
            request
                .as_bytes()
                .windows(32)
                .any(|window| window == expected.as_slice()),
            "{serialization:?}"
        );
    }
}

#[test]
fn a_compact_jws_becomes_flattened_with_its_sigtst() {
    let jws = sign(Serialization::Compact);
    let stamped = stamp_jws(&jws, &SignerPath::signer(0), SHA256, &name("compact"));
    let opened = Jws::open(&stamped).unwrap();
    assert_eq!(opened.serialization(), Serialization::Flattened);
    let signature = &opened.signatures()[0];
    assert_eq!(signature.defects(), []);
    let component = &signature.components()[0];
    assert_eq!(component.encoding(), Encoding::Base64Url);
    assert_eq!(component.name(), Some("sigTst"));
    let text = String::from_utf8(jws).unwrap();
    let [protected, payload, value] = text.split('.').collect::<Vec<_>>()[..] else {
        panic!("not compact");
    };
    let element = b64url(component.json());
    assert_eq!(
        String::from_utf8(stamped).unwrap(),
        format!(
            r#"{{"payload":"{payload}","protected":"{protected}","header":{{"etsiU":["{element}"]}},"signature":"{value}"}}"#
        )
    );
}

#[test]
fn sigtst_is_read_typed() {
    let jws = sign(Serialization::Flattened);
    let stamped = stamp_jws(&jws, &SignerPath::signer(0), SHA256, &name("flattened"));
    let opened = Jws::open(&stamped).unwrap();
    let tokens = opened.signatures()[0].signature_time_stamps();
    assert_eq!(tokens.len(), 1);
    let signature = b64url(opened.signatures()[0].signature_value());
    assert_eq!(
        tokens[0].imprint().digest(),
        sha2::Sha256::digest(signature.as_bytes()).as_slice()
    );
}

#[test]
fn sigtst_is_appended_in_the_mode_of_etsiu() {
    let jws = sign(Serialization::Flattened);
    let once = stamp_jws(&jws, &SignerPath::signer(0), SHA256, &name("flattened"));
    let text = String::from_utf8(once.clone()).unwrap();
    let component = Jws::open(&once).unwrap().signatures()[0].components()[0]
        .json()
        .to_vec();
    let element = b64url(&component);
    let clear = text.replacen(
        &format!("\"{element}\""),
        &format!(" {} ", String::from_utf8(component).unwrap()),
        1,
    );
    let opened = Jws::open(clear.as_bytes()).unwrap();
    assert_eq!(
        opened.signatures()[0].components()[0].encoding(),
        Encoding::Clear
    );
    let again = opened
        .signature_time_stamp_request(&SignerPath::signer(0), SHA256, None, &mut FixedRng(0x91))
        .unwrap();
    let twice = opened
        .add_signature_time_stamp(
            &SignerPath::signer(0),
            &token(&name("flattened-twice"), &again),
        )
        .unwrap();
    let twice = String::from_utf8(twice).unwrap();
    let components = Jws::open(twice.as_bytes()).unwrap();
    let components = components.signatures()[0].components();
    assert_eq!(components.len(), 2);
    assert_eq!(components[1].encoding(), Encoding::Clear);
    assert_eq!(components[1].name(), Some("sigTst"));
    assert!(twice.starts_with(&clear[..clear.len() - 3]));

    let base64 = Jws::open(&once).unwrap();
    let again = base64
        .signature_time_stamp_request(&SignerPath::signer(0), SHA256, None, &mut FixedRng(0x92))
        .unwrap();
    let token = token(&name("flattened-second"), &again);
    let twice = base64
        .add_signature_time_stamp(&SignerPath::signer(0), &token)
        .unwrap();
    let components = Jws::open(&twice).unwrap();
    let components = components.signatures()[0].components();
    assert_eq!(components[1].encoding(), Encoding::Base64Url);
    assert_eq!(components[1].name(), Some("sigTst"));
}

#[test]
fn each_signature_of_a_general_jws_is_stamped_by_its_path() {
    let jws = sign(Serialization::General);
    let stamped = stamp_jws(&jws, &SignerPath::signer(0), SHA256, &name("general"));
    let opened = Jws::open(&stamped).unwrap();
    assert_eq!(opened.serialization(), Serialization::General);
    assert_eq!(opened.signatures()[0].signature_time_stamps().len(), 1);
    let before = String::from_utf8(jws).unwrap();
    let after = String::from_utf8(stamped).unwrap();
    let element = b64url(opened.signatures()[0].components()[0].json());
    assert_eq!(
        after,
        before.replacen(
            "\"}]}",
            &format!("\",\"header\":{{\"etsiU\":[\"{element}\"]}}}}]}}"),
            1
        )
    );
}

#[test]
fn a_token_over_something_else_is_refused() {
    let jws = sign(Serialization::Flattened);
    let error = Jws::open(&jws)
        .unwrap()
        .add_signature_time_stamp(&SignerPath::signer(0), &other_token())
        .unwrap_err();
    assert!(
        matches!(error, Error::TimeStamp(TimeStampError::ImprintMismatch)),
        "{error:?}"
    );
}

#[test]
fn a_signer_that_is_not_there_is_refused() {
    let jws = sign(Serialization::Flattened);
    let opened = Jws::open(&jws).unwrap();
    let path = SignerPath::signer(1);
    assert!(matches!(
        opened.signature_time_stamp_request(&path, SHA256, None, &mut FixedRng(0x91)),
        Err(Error::SignerNotFound {
            signer: 1,
            signers: 1
        })
    ));
    assert!(matches!(
        opened.add_signature_time_stamp(&path, &other_token()),
        Err(Error::SignerNotFound {
            signer: 1,
            signers: 1
        })
    ));
}

#[test]
fn a_signature_with_a_defect_is_refused() {
    let protected = r#"{"alg":"RS256","x5t#S256":"AAAA"}"#;
    let jws = format!(
        r#"{{"protected":"{}","signature":"AAAA"}}"#,
        b64url(protected.as_bytes())
    );
    let opened = Jws::open(jws.as_bytes()).unwrap();
    let expected = Error::DefectiveSignature {
        signature: 0,
        defect: Defect::NoSigningTime,
    };
    let error = opened
        .signature_time_stamp_request(&SignerPath::signer(0), SHA256, None, &mut FixedRng(0x91))
        .unwrap_err();
    assert_eq!(error.to_string(), expected.to_string());
    let error = opened
        .add_signature_time_stamp(&SignerPath::signer(0), &other_token())
        .unwrap_err();
    assert_eq!(error.to_string(), expected.to_string());
}

#[test]
fn an_http_headers_sig_d_is_not_stamped() {
    let protected = r#"{"alg":"RS256","iat":1792584000,"x5t#S256":"AAAA","sigD":{"mId":"http://uri.etsi.org/19182/HttpHeaders","pars":[]},"crit":["sigD"]}"#;
    let jws = format!(
        r#"{{"protected":"{}","signature":"AAAA"}}"#,
        b64url(protected.as_bytes())
    );
    let error = Jws::open(jws.as_bytes())
        .unwrap()
        .signature_time_stamp_request(&SignerPath::signer(0), SHA256, None, &mut FixedRng(0x91))
        .unwrap_err();
    assert!(
        matches!(error, Error::HttpHeadersSigD { signature: 0 }),
        "{error:?}"
    );
}
