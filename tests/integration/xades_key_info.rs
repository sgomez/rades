//! Signed `KeyInfo` through the public API: off by default, its own reference and format when on.

use crate::common;

use base64ct::{Base64, Encoding};
use rades::xades::{self, Canonicalization, Detached, Options};
use rades::{DigestAlgorithm, SignatureAlgorithm, SigningTime};
use sha2::Digest as _;

const RSA_SHA256: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);
const DS: &str = "http://www.w3.org/2000/09/xmldsig#";

fn time() -> SigningTime {
    SigningTime::from_unix_seconds(1_792_584_000).unwrap()
}

fn complete(pending: xades::PendingSignature) -> String {
    let value = common::sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
    String::from_utf8(pending.complete(&[value]).unwrap()).unwrap()
}

fn enveloping(options: &Options) -> String {
    complete(
        xades::sign_enveloping(
            b"hello",
            "text/plain",
            &common::certificate("signer-rsa"),
            RSA_SHA256,
            time(),
            options,
        )
        .unwrap(),
    )
}

fn detached(options: &Options) -> String {
    complete(
        xades::sign_detached(
            &[Detached::from_bytes("hello.txt", "text/plain", b"hello")],
            &common::certificate("signer-rsa"),
            RSA_SHA256,
            time(),
            options,
        )
        .unwrap(),
    )
}

fn between<'a>(text: &'a str, start: &str, end: &str) -> &'a str {
    let from = text.find(start).unwrap_or_else(|| panic!("no {start}")) + start.len();
    let to = from + text[from..].find(end).unwrap();
    &text[from..to]
}

fn references(xml: &str) -> Vec<&str> {
    between(xml, "<ds:SignedInfo>", "</ds:SignedInfo>")
        .split("<ds:Reference ")
        .skip(1)
        .collect()
}

fn signed() -> Options {
    Options::default().sign_key_info(true)
}

#[test]
fn the_key_info_is_not_signed_by_default() {
    for xml in [
        enveloping(&Options::default()),
        detached(&Options::default()),
    ] {
        assert!(xml.contains("<ds:KeyInfo>"), "{xml}");
        assert!(!xml.contains("text/xml"));
        assert_eq!(references(&xml).len(), 2, "{xml}");
        assert!(!xml.contains("<ds:KeyInfo Id="));
    }
}

#[test]
fn a_signed_key_info_has_an_id_its_own_reference_and_its_own_data_object_format() {
    for xml in [enveloping(&signed()), detached(&signed())] {
        let key_id = between(&xml, "<ds:KeyInfo Id=\"", "\"");
        let refs = references(&xml);
        assert_eq!(refs.len(), 3, "{xml}");
        let reference = refs[1];
        assert!(
            reference.contains(&format!("URI=\"#{key_id}\"")),
            "{reference}"
        );
        assert!(reference.contains(
            "<ds:Transforms><ds:Transform Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\">"
        ));
        let reference_id = between(reference, "Id=\"", "\"");
        let format = format!(
            "<xades:DataObjectFormat ObjectReference=\"#{reference_id}\"><xades:MimeType>text/xml\
             </xades:MimeType></xades:DataObjectFormat>"
        );
        assert!(xml.contains(&format), "{xml}");
    }
}

#[test]
fn the_signed_properties_reference_stays_last() {
    for xml in [enveloping(&signed()), detached(&signed())] {
        let refs = references(&xml);
        assert!(
            refs.last().unwrap().contains("#SignedProperties\""),
            "{xml}"
        );
    }
}

#[test]
fn the_key_info_reference_digests_its_canonical_form_in_the_chosen_canonicalization() {
    for c14n in [
        Canonicalization::Exclusive,
        Canonicalization::Inclusive10,
        Canonicalization::Inclusive11,
    ] {
        let xml = enveloping(&signed().signature_canonicalization(c14n));
        let key_id = between(&xml, "<ds:KeyInfo Id=\"", "\"");
        let body = between(
            &xml,
            &format!("<ds:KeyInfo Id=\"{key_id}\">"),
            "</ds:KeyInfo>",
        );
        let canonical =
            format!("<ds:KeyInfo xmlns:ds=\"{DS}\" Id=\"{key_id}\">{body}</ds:KeyInfo>");
        let reference = references(&xml)[1];
        let digest = between(reference, "<ds:DigestValue>", "<");
        assert_eq!(
            digest,
            Base64::encode_string(&sha2::Sha256::digest(canonical.as_bytes()))
        );
    }
}

#[test]
fn inclusive_c14n_10_names_itself_on_every_reference_that_ends_in_a_node_set() {
    let xml = enveloping(&signed().signature_canonicalization(Canonicalization::Inclusive10));
    let c14n = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";
    let refs = references(&xml);
    assert_eq!(refs.len(), 3);
    for reference in &refs[1..] {
        assert!(
            reference.contains(&format!("<ds:Transform Algorithm=\"{c14n}\">")),
            "{reference}"
        );
    }
}
