//! A `ds:Manifest` one level deep through the public API.

mod common;

use rades::xades::{self, Detached, Options};
use rades::{DigestAlgorithm, Error, SignatureAlgorithm, SigningTime};
use sha2::Digest as _;

/// 2026-10-21T12:00:00Z, within the test signers' validity.
const SIGNING_TIME: u64 = 1_792_584_000;
const RSA_SHA256: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);
const DSIG: &str = "http://www.w3.org/2000/09/xmldsig#";

fn manifest(members: &[Detached]) -> Result<xades::PendingSignature, Error> {
    xades::sign_manifest(
        members,
        &common::certificate("signer-rsa"),
        RSA_SHA256,
        SigningTime::from_unix_seconds(SIGNING_TIME).unwrap(),
        &Options::default(),
    )
}

fn complete(pending: xades::PendingSignature) -> String {
    let value = common::sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
    String::from_utf8(pending.complete(&[value]).unwrap()).unwrap()
}

fn between<'a>(text: &'a str, start: &str, end: &str) -> &'a str {
    let from = text.find(start).unwrap_or_else(|| panic!("no {start}")) + start.len();
    let to = from + text[from..].find(end).unwrap();
    &text[from..to]
}

fn base64_sha256(bytes: &[u8]) -> String {
    use base64ct::{Base64, Encoding};
    Base64::encode_string(&sha2::Sha256::digest(bytes))
}

fn two() -> xades::PendingSignature {
    manifest(&[
        Detached::from_bytes("a.txt", "text/plain", b"a"),
        Detached::from_bytes("b.pdf", "application/pdf", b"b"),
    ])
    .unwrap()
}

#[test]
fn the_manifest_lists_each_reference_inside_an_object() {
    let xml = complete(two());
    let object = between(&xml, "</ds:Object><ds:Object>", "</ds:Object>");
    assert!(object.starts_with("<ds:Manifest Id=\"m-"), "{object}");
    let list = between(&xml, "<ds:Manifest Id=\"", "</ds:Manifest>");
    let id = between(&xml, "<ds:Manifest Id=\"m-", "\"");
    assert_eq!(list.matches("<ds:Reference ").count(), 2);
    assert!(list.contains(&format!("<ds:Reference Id=\"m-{id}-1\" URI=\"a.txt\">")));
    assert!(list.contains(&format!("<ds:Reference Id=\"m-{id}-2\" URI=\"b.pdf\">")));
    assert!(list.contains(&format!("<ds:DigestValue>{}<", base64_sha256(b"a"))));
    assert!(list.contains(&format!("<ds:DigestValue>{}<", base64_sha256(b"b"))));
}

#[test]
fn the_signature_references_the_manifest_and_canonicalizes_it() {
    let xml = complete(two());
    let id = between(&xml, "<ds:Manifest Id=\"m-", "\"");
    let signed_info = between(&xml, "<ds:SignedInfo>", "</ds:SignedInfo>");
    assert_eq!(signed_info.matches("<ds:Reference ").count(), 2);
    let reference = between(signed_info, "<ds:Reference Id=\"", "</ds:Reference>");
    assert!(reference.contains(&format!("Type=\"{DSIG}Manifest\" URI=\"#m-{id}\">")));
    assert!(reference.contains(
        "<ds:Transform Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"></ds:Transform>"
    ));
}

#[test]
fn the_manifest_reference_digests_the_canonical_manifest() {
    let xml = complete(two());
    let id = between(&xml, "<ds:Manifest Id=\"m-", "\"");
    let list = format!(
        "<ds:Manifest xmlns:ds=\"{DSIG}\" Id=\"m-{id}\">{}</ds:Manifest>",
        between(
            &xml,
            &format!("<ds:Manifest Id=\"m-{id}\">"),
            "</ds:Manifest>"
        )
    );
    let reference = between(&xml, &format!("URI=\"#m-{id}\">"), "</ds:Reference>");
    assert!(reference.contains(&format!(
        "<ds:DigestValue>{}<",
        base64_sha256(list.as_bytes())
    )));
}

#[test]
fn the_manifest_and_each_reference_inside_have_a_data_object_format() {
    let xml = complete(two());
    let id = between(&xml, "<ds:Manifest Id=\"m-", "\"");
    let properties = between(
        &xml,
        "<xades:SignedDataObjectProperties>",
        "</xades:SignedDataObjectProperties>",
    );
    let format = |reference: String, mime: &str| {
        format!(
            "<xades:DataObjectFormat ObjectReference=\"#{reference}\"><xades:MimeType>{mime}\
             </xades:MimeType></xades:DataObjectFormat>"
        )
    };
    assert_eq!(
        properties,
        [
            format(
                between(&xml, "<ds:Reference Id=\"", "\"").to_owned(),
                "text/xml"
            ),
            format(format!("m-{id}-1"), "text/plain"),
            format(format!("m-{id}-2"), "application/pdf"),
        ]
        .concat()
    );
}

#[test]
fn a_digest_alone_stands_for_a_member() {
    let digest = sha2::Sha256::digest(b"a");
    let from_digest =
        complete(manifest(&[Detached::from_digest("a.txt", "text/plain", &digest)]).unwrap());
    let from_bytes =
        complete(manifest(&[Detached::from_bytes("a.txt", "text/plain", b"a")]).unwrap());
    assert_eq!(from_digest, from_bytes);
}

#[test]
fn the_same_inputs_give_the_same_bytes() {
    assert_eq!(complete(two()), complete(two()));
}

#[test]
fn a_member_that_cannot_be_signed_is_refused_before_any_data_to_sign() {
    assert!(matches!(manifest(&[]), Err(Error::NoSignedObjects)));
    assert!(matches!(
        manifest(&[Detached::from_bytes("a.txt", " ", b"a")]),
        Err(Error::EmptyText { field: "mime type" })
    ));
    assert!(matches!(
        manifest(&[Detached::from_bytes("#a", "text/plain", b"a")]),
        Err(Error::NotAnExternalUri)
    ));
    assert!(matches!(
        manifest(&[Detached::from_digest("a.txt", "text/plain", &[0; 20])]),
        Err(Error::DigestLength { .. })
    ));
}
