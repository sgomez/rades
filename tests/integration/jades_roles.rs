//! `srAts` (TS 119 182-1, section 5.2.5): claimed and certified roles signed and read back as the
//! shared `SignerAttributesV2`.

use crate::common;

use base64ct::{Base64UrlUnpadded, Encoding as _};
use rades::jades::{self, Jws, Options, Payload, Serialization};
use rades::{DigestAlgorithm, Error, SignatureAlgorithm, SignerAttributesV2, SigningTime};

const TIME: u64 = 1_792_584_000;
const RS256: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);

/// `SEQUENCE { SEQUENCE { OCTET STRING "abc" } }`, base64 of the inner item below.
const CERTIFIED: [u8; 9] = [0x30, 0x07, 0x30, 0x05, 0x04, 0x03, 0x61, 0x62, 0x63];
const CERTIFIED_ITEM_BASE64: &str = "MAUEA2FiYw==";

fn sign(options: &Options) -> Result<Vec<u8>, Error> {
    let pending = jades::sign(
        Payload::Attached(b"Hello, JAdES!\n"),
        Serialization::Compact,
        &common::certificate("signer-rsa"),
        RS256,
        SigningTime::from_unix_seconds(TIME).unwrap(),
        options,
    )?;
    let value = common::sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
    pending.complete(&[value])
}

fn srats(jws: &Jws) -> String {
    String::from_utf8(jws.signatures()[0].header_member("srAts").unwrap().to_vec()).unwrap()
}

fn signed(attributes: SignerAttributesV2) -> Jws {
    Jws::open(&sign(&Options::default().signer_attributes(attributes)).unwrap()).unwrap()
}

#[test]
fn claimed_roles_are_written_as_text_and_read_back() {
    let attributes = SignerAttributesV2::claimed_roles(["supplier", "tester"]);
    let jws = signed(attributes.clone());
    assert_eq!(
        srats(&jws),
        r#"{"claimed":[{"mediaType":"text/plain","encoding":"binary","qVals":["supplier","tester"]}]}"#
    );
    assert_eq!(jws.signatures()[0].signer_attributes(), Some(attributes));
}

#[test]
fn control_characters_in_a_role_are_escaped() {
    let attributes = SignerAttributesV2::claimed_roles(["a\u{1}\"\\\n\r\tb"]);
    let jws = signed(attributes.clone());
    assert_eq!(
        srats(&jws),
        r#"{"claimed":[{"mediaType":"text/plain","encoding":"binary","qVals":["a\u0001\"\\\n\r\tb"]}]}"#
    );
    assert_eq!(jws.signatures()[0].signer_attributes(), Some(attributes));
}

#[test]
fn certified_attributes_are_written_as_x509_attribute_certificates_and_read_back() {
    let attributes = SignerAttributesV2::claimed_roles(Vec::<String>::new())
        .with_certified_attributes(CERTIFIED);
    let jws = signed(attributes.clone());
    assert_eq!(
        srats(&jws),
        format!(r#"{{"certified":[{{"x509AttrCert":{{"val":"{CERTIFIED_ITEM_BASE64}"}}}}]}}"#)
    );
    assert_eq!(jws.signatures()[0].signer_attributes(), Some(attributes));
}

#[test]
fn claimed_and_certified_are_written_together() {
    let attributes =
        SignerAttributesV2::claimed_roles(["supplier"]).with_certified_attributes(CERTIFIED);
    let jws = signed(attributes.clone());
    assert_eq!(
        srats(&jws),
        format!(
            r#"{{"certified":[{{"x509AttrCert":{{"val":"{CERTIFIED_ITEM_BASE64}"}}}}],"claimed":[{{"mediaType":"text/plain","encoding":"binary","qVals":["supplier"]}}]}}"#
        )
    );
    assert_eq!(jws.signatures()[0].signer_attributes(), Some(attributes));
}

#[test]
fn no_attributes_leave_srats_out() {
    let jws = Jws::open(&sign(&Options::default()).unwrap()).unwrap();
    assert_eq!(jws.signatures()[0].header_member("srAts"), None);
    assert_eq!(jws.signatures()[0].signer_attributes(), None);
}

#[test]
fn attributes_without_a_role_or_a_certificate_are_refused() {
    let attributes = SignerAttributesV2::claimed_roles(Vec::<String>::new());
    let error = sign(&Options::default().signer_attributes(attributes)).unwrap_err();
    assert!(matches!(error, Error::NoClaimedRoles), "{error:?}");
}

#[test]
fn an_empty_role_is_refused() {
    let attributes = SignerAttributesV2::claimed_roles([""]);
    let error = sign(&Options::default().signer_attributes(attributes)).unwrap_err();
    assert!(matches!(error, Error::EmptyText { .. }), "{error:?}");
}

#[test]
fn certified_attributes_that_are_not_x509_are_refused() {
    for der in [
        vec![0x30, 0x05, 0xa0, 0x03, 0x04, 0x01, 0x61],
        vec![0x04, 0x01, 0x61],
        vec![0x30, 0x09, 0x30],
    ] {
        let attributes =
            SignerAttributesV2::claimed_roles(["supplier"]).with_certified_attributes(der);
        let error = sign(&Options::default().signer_attributes(attributes)).unwrap_err();
        assert!(
            matches!(error, Error::UnsupportedSignerAttributes),
            "{error:?}"
        );
    }
}

#[test]
fn decoded_attributes_it_cannot_write_are_refused() {
    for attributes in crate::cades_signer_attributes::unwritable_attributes() {
        let error = sign(&Options::default().signer_attributes(attributes)).unwrap_err();
        assert_eq!(error, Error::UnsupportedSignerAttributes);
    }
}

fn opened(srats: &str) -> Jws {
    let header = format!(r#"{{"alg":"RS256","srAts":{srats}}}"#);
    let text = format!(
        "{}.{}.{}",
        Base64UrlUnpadded::encode_string(header.as_bytes()),
        Base64UrlUnpadded::encode_string(b"x"),
        Base64UrlUnpadded::encode_string(b"v")
    );
    Jws::open(text.as_bytes()).unwrap()
}

#[test]
fn what_does_not_convert_without_loss_stays_raw() {
    for srats in [
        r#"{"claimed":[{"mediaType":"text/plain","encoding":"binary","qVals":["a"]}],"signedAssertions":[{"mediaType":"application/json","encoding":"binary","qVals":[{}]}]}"#,
        r#"{"certified":[{"otherAttrCert":{"val":"MAUEA2FiYw=="}}]}"#,
        r#"{"certified":[{"x509AttrCert":{"val":"MAUEA2FiYw=="},"x-a":1}]}"#,
        r#"{"certified":[{"x509AttrCert":{"val":"MAUEA2FiYw==","x-a":1}}]}"#,
        r#"{"claimed":[{"mediaType":"text/plain","encoding":"binary","qVals":["a"],"x-a":1}]}"#,
        r#"{"certified":[{"x509AttrCert":{"val":"not base64!"}}]}"#,
        r#"{"claimed":[{"mediaType":"application/octet-stream","encoding":"base64","qVals":["AQID"]}]}"#,
        r#"{"claimed":[{"mediaType":"text/plain","encoding":"binary","qVals":[1]}]}"#,
        r#"{"claimed":[]}"#,
        "{}",
        r#"["supplier"]"#,
    ] {
        let jws = opened(srats);
        let signature = &jws.signatures()[0];
        assert_eq!(signature.signer_attributes(), None, "{srats}");
        assert_eq!(signature.header_member("srAts"), Some(srats.as_bytes()));
    }
}
