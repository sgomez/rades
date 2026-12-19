//! Detached XAdES B-B and enveloping with several references through the public API.

use crate::common;

use rades::xades::{self, Detached, Object, Options};
use rades::{DataToSign, DigestAlgorithm, Error, SignatureAlgorithm, SigningTime};
use sha2::Digest as _;

/// 2026-10-21T12:00:00Z, within the test signers' validity.
const SIGNING_TIME: u64 = 1_792_584_000;
const RSA_SHA256: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);

fn time() -> SigningTime {
    SigningTime::from_unix_seconds(SIGNING_TIME).unwrap()
}

fn complete(pending: xades::PendingSignature) -> String {
    let value = common::sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
    String::from_utf8(pending.complete(&[value]).unwrap()).unwrap()
}

fn detached(references: &[Detached]) -> Result<xades::PendingSignature, Error> {
    xades::sign_detached(
        references,
        &common::certificate("signer-rsa"),
        RSA_SHA256,
        time(),
        &Options::default(),
    )
}

fn enveloping(objects: &[Object]) -> Result<xades::PendingSignature, Error> {
    xades::sign_enveloping_all(
        objects,
        &common::certificate("signer-rsa"),
        RSA_SHA256,
        time(),
        &Options::default(),
    )
}

fn between<'a>(text: &'a str, start: &str, end: &str) -> &'a str {
    let from = text.find(start).unwrap_or_else(|| panic!("no {start}")) + start.len();
    let to = from + text[from..].find(end).unwrap();
    &text[from..to]
}

fn sha256_base64(bytes: &[u8]) -> String {
    use base64ct::{Base64, Encoding};
    Base64::encode_string(&sha2::Sha256::digest(bytes))
}

#[test]
fn a_detached_reference_names_its_uri_and_digests_the_bytes_as_they_are() {
    let xml =
        complete(detached(&[Detached::from_bytes("hello.txt", "text/plain", b"hello")]).unwrap());
    assert!(!xml.contains("<ds:Object Id"));
    let reference = between(&xml, "<ds:Reference Id=\"", "</ds:Reference>");
    assert!(reference.contains("URI=\"hello.txt\">"), "{reference}");
    assert!(!reference.contains("Type="));
    assert!(!reference.contains("<ds:Transforms>"));
    assert!(reference.contains(&format!("<ds:DigestValue>{}<", sha256_base64(b"hello"))));
}

#[test]
fn a_digest_alone_stands_for_the_content() {
    let digest = sha2::Sha256::digest(b"<foreign/>");
    let from_digest = complete(
        detached(&[Detached::from_digest(
            "foreign.xml",
            "application/xml",
            &digest,
        )])
        .unwrap(),
    );
    let from_bytes = complete(
        detached(&[Detached::from_bytes(
            "foreign.xml",
            "application/xml",
            b"<foreign/>",
        )])
        .unwrap(),
    );
    assert_eq!(from_digest, from_bytes);
}

#[test]
fn a_digest_of_the_wrong_length_is_refused_before_any_data_to_sign() {
    let result = detached(&[Detached::from_digest("a.xml", "application/xml", &[0; 20])]);
    assert!(matches!(
        result,
        Err(Error::DigestLength {
            expected: 32,
            actual: 20,
            ..
        })
    ));
}

#[test]
fn several_detached_references_each_have_their_data_object_format() {
    let xml = complete(
        detached(&[
            Detached::from_bytes("a.txt", "text/plain", b"a"),
            Detached::from_bytes("b.pdf", "application/pdf", b"b"),
        ])
        .unwrap(),
    );
    let id = between(&xml, "Id=\"", "\"");
    let signed_info = between(&xml, "<ds:SignedInfo>", "</ds:SignedInfo>");
    assert_eq!(signed_info.matches("<ds:Reference ").count(), 3);
    assert!(signed_info.contains(&format!("<ds:Reference Id=\"r-{id}-1\" URI=\"a.txt\">")));
    assert!(signed_info.contains(&format!("<ds:Reference Id=\"r-{id}-2\" URI=\"b.pdf\">")));
    let properties = between(
        &xml,
        "<xades:SignedDataObjectProperties>",
        "</xades:SignedDataObjectProperties>",
    );
    assert_eq!(
        properties,
        format!(
            "<xades:DataObjectFormat ObjectReference=\"#r-{id}-1\"><xades:MimeType>text/plain\
             </xades:MimeType></xades:DataObjectFormat>\
             <xades:DataObjectFormat ObjectReference=\"#r-{id}-2\"><xades:MimeType>application/pdf\
             </xades:MimeType></xades:DataObjectFormat>"
        )
    );
}

#[test]
fn a_uri_is_escaped_as_an_attribute() {
    let xml =
        complete(detached(&[Detached::from_bytes("a&b \"c\".txt", "text/plain", b"a")]).unwrap());
    assert!(xml.contains("URI=\"a&amp;b &quot;c&quot;.txt\""));
}

#[test]
fn several_objects_are_enveloped_each_with_its_reference_and_format() {
    let xml = complete(
        enveloping(&[
            Object::new("text/plain", b"one"),
            Object::new("application/octet-stream", b"two"),
        ])
        .unwrap(),
    );
    let id = between(&xml, "Id=\"", "\"");
    assert!(xml.contains(&format!("<ds:Object Id=\"o-{id}\">b25l</ds:Object>")));
    assert!(xml.contains(&format!("<ds:Object Id=\"o-{id}-2\">dHdv</ds:Object>")));
    let signed_info = between(&xml, "<ds:SignedInfo>", "</ds:SignedInfo>");
    assert!(signed_info.contains(&format!("URI=\"#o-{id}\"")));
    assert!(signed_info.contains(&format!("URI=\"#o-{id}-2\"")));
    assert_eq!(signed_info.matches("<ds:Reference ").count(), 3);
    assert!(xml.contains(&format!(
        "<xades:DataObjectFormat ObjectReference=\"#r-{id}-2\"><xades:MimeType>\
         application/octet-stream</xades:MimeType>"
    )));
}

#[test]
fn the_data_to_sign_covers_every_reference() {
    let one = detached(&[Detached::from_bytes("a.txt", "text/plain", b"a")]).unwrap();
    let two = detached(&[
        Detached::from_bytes("a.txt", "text/plain", b"a"),
        Detached::from_bytes("b.txt", "text/plain", b"b"),
    ])
    .unwrap();
    let bytes = |p: &xades::PendingSignature| -> DataToSign { p.data_to_sign()[0].clone() };
    assert_ne!(bytes(&one).bytes(), bytes(&two).bytes());
}

#[test]
fn the_same_inputs_give_the_same_bytes() {
    let sign = || complete(detached(&[Detached::from_bytes("a.txt", "text/plain", b"a")]).unwrap());
    assert_eq!(sign(), sign());
}

#[test]
fn a_blank_mime_type_is_refused() {
    assert!(matches!(
        detached(&[Detached::from_bytes("a.txt", " ", b"a")]),
        Err(Error::EmptyText { field: "mime type" })
    ));
    assert!(matches!(
        enveloping(&[Object::new("", b"a")]),
        Err(Error::EmptyText { field: "mime type" })
    ));
}

#[test]
fn no_reference_is_refused() {
    assert!(matches!(detached(&[]), Err(Error::NoSignedObjects)));
    assert!(matches!(enveloping(&[]), Err(Error::NoSignedObjects)));
}

#[test]
fn a_detached_uri_that_names_nothing_outside_is_refused() {
    for uri in ["", "#inside"] {
        assert!(
            matches!(
                detached(&[Detached::from_bytes(uri, "text/plain", b"a")]),
                Err(Error::NotAnExternalUri)
            ),
            "{uri:?}"
        );
    }
}
