//! Internally detached XAdES B-B and the insertion point, through `Document`.

use crate::common;

use rades::xades::{Canonicalization, Document, EnvelopedForm, Options};
use rades::{DigestAlgorithm, Error, SignatureAlgorithm, SigningTime};

/// 2026-10-21T12:00:00Z, within the test signers' validity.
const SIGNING_TIME: u64 = 1_792_584_000;
const RSA_SHA256: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);
const ECDSA_SHA384: SignatureAlgorithm = SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha384);
const DOCUMENT: &[u8] =
    b"<doc xmlns=\"urn:example\"><a xml:id=\"a1\">Hello</a><part id=\"p\"><b Id=\"b1\">B</b></part></doc>";
const A1_CANONICAL: &[u8] = b"<a xmlns=\"urn:example\" xml:id=\"a1\">Hello</a>";

fn sign(xml: &[u8], target: &str, options: &Options) -> Result<Vec<u8>, Error> {
    let pending = Document::open(xml)?.sign_internally_detached(
        target,
        "text/xml",
        &common::certificate("signer-rsa"),
        RSA_SHA256,
        SigningTime::from_unix_seconds(SIGNING_TIME).unwrap(),
        options,
    )?;
    let value = common::sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
    pending.complete(&[value])
}

fn co_sign(xml: &[u8], target: &str, options: &Options) -> Result<Vec<u8>, Error> {
    let pending = Document::open(xml)?.co_sign_internally_detached(
        target,
        "text/xml",
        &common::certificate("signer-ecdsa"),
        ECDSA_SHA384,
        SigningTime::from_unix_seconds(SIGNING_TIME + 3600).unwrap(),
        options,
    )?;
    let value = common::sign_ecdsa("signer-ecdsa", &pending.data_to_sign()[0]);
    pending.complete(&[value])
}

fn sha256_base64(bytes: &[u8]) -> String {
    use base64ct::{Base64, Encoding as _};
    use sha2::Digest as _;
    Base64::encode_string(&sha2::Sha256::digest(bytes))
}

fn find(haystack: &[u8], needle: &[u8]) -> usize {
    haystack
        .windows(needle.len())
        .position(|w| w == needle)
        .unwrap()
}

fn text(bytes: &[u8]) -> &str {
    std::str::from_utf8(bytes).unwrap()
}

#[test]
fn the_signature_references_the_element_and_digests_its_canonical_form() {
    let signed = sign(DOCUMENT, "a1", &Options::default()).unwrap();
    let at = find(DOCUMENT, b"</doc>");
    assert_eq!(&signed[..at], &DOCUMENT[..at]);
    assert!(signed.ends_with(b"</ds:Signature></doc>"));
    let reference = &text(&signed)[text(&signed).find("URI=\"#a1\"").unwrap()..];
    let reference = &reference[..reference.find("</ds:Reference>").unwrap()];
    assert!(reference.contains("http://www.w3.org/2006/12/xml-c14n11"));
    assert!(reference.contains(&format!(
        "<ds:DigestValue>{}</ds:DigestValue>",
        sha256_base64(A1_CANONICAL)
    )));
}

#[test]
fn an_element_is_named_by_any_attribute_whose_local_name_is_id() {
    let signed = sign(DOCUMENT, "b1", &Options::default()).unwrap();
    assert!(text(&signed).contains("URI=\"#b1\""));
}

#[test]
fn a_missing_identifier_is_refused() {
    let error = sign(DOCUMENT, "nothing", &Options::default()).unwrap_err();
    assert!(matches!(error, Error::IdentifierMissing(id) if id == "nothing"));
}

#[test]
fn a_repeated_identifier_is_refused() {
    let xml = b"<doc><a id=\"x\">1</a><b Id=\"x\">2</b></doc>";
    let error = sign(xml, "x", &Options::default()).unwrap_err();
    assert!(matches!(error, Error::IdentifierRepeated(id) if id == "x"));
}

#[test]
fn a_document_that_already_holds_a_signature_is_refused() {
    let signed = sign(DOCUMENT, "a1", &Options::default()).unwrap();
    let error = sign(&signed, "a1", &Options::default()).unwrap_err();
    assert!(matches!(error, Error::AlreadySigned));
}

#[test]
fn the_signature_goes_as_the_last_child_of_the_named_element() {
    let signed = sign(DOCUMENT, "a1", &Options::default().insertion_point("p")).unwrap();
    let at = find(DOCUMENT, b"</part>");
    let added = signed.len() - DOCUMENT.len();
    assert_eq!(&signed[..at], &DOCUMENT[..at]);
    assert_eq!(&signed[at + added..], &DOCUMENT[at..]);
    assert!(text(&signed[at..at + added]).starts_with("<ds:Signature "));
}

#[test]
fn an_enveloped_signature_goes_as_the_last_child_of_the_named_element() {
    let pending = Document::open(DOCUMENT)
        .unwrap()
        .sign_enveloped(
            EnvelopedForm::Alone,
            "text/xml",
            &common::certificate("signer-rsa"),
            RSA_SHA256,
            SigningTime::from_unix_seconds(SIGNING_TIME).unwrap(),
            &Options::default().insertion_point("p"),
        )
        .unwrap();
    let value = common::sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
    let signed = pending.complete(&[value]).unwrap();
    let at = find(DOCUMENT, b"</part>");
    assert_eq!(&signed[..at], &DOCUMENT[..at]);
    assert!(text(&signed[at..]).starts_with("<ds:Signature "));
}

#[test]
fn a_signature_inside_what_it_signs_is_refused() {
    for place in ["p", "b1"] {
        let error = sign(DOCUMENT, "p", &Options::default().insertion_point(place)).unwrap_err();
        assert!(matches!(error, Error::SignatureInsideSigned), "{place}");
    }
}

#[test]
fn the_root_cannot_be_signed_with_the_signature_in_it() {
    let xml = b"<doc id=\"d\"><a/></doc>";
    let error = sign(xml, "d", &Options::default()).unwrap_err();
    assert!(matches!(error, Error::SignatureInsideSigned));
}

#[test]
fn an_empty_element_that_is_not_the_root_is_refused_as_the_insertion_point() {
    let xml = b"<doc><p id=\"p\"/><a id=\"a\">x</a></doc>";
    let error = sign(xml, "a", &Options::default().insertion_point("p")).unwrap_err();
    assert!(matches!(error, Error::EmptyInsertionPoint(id) if id == "p"));
}

#[test]
fn an_insertion_point_with_no_identifier_or_a_repeated_one_is_refused() {
    let error = sign(DOCUMENT, "a1", &Options::default().insertion_point("none")).unwrap_err();
    assert!(matches!(error, Error::IdentifierMissing(_)));
    let xml = b"<doc><p id=\"p\"></p><q Id=\"p\"></q><a id=\"a\">x</a></doc>";
    let error = sign(xml, "a", &Options::default().insertion_point("p")).unwrap_err();
    assert!(matches!(error, Error::IdentifierRepeated(_)));
}

#[test]
fn an_inherited_xml_attribute_of_the_signed_elements_ancestors_is_refused_by_name() {
    let xml = b"<doc xml:lang=\"es\"><a id=\"a1\">x</a></doc>";
    let error = sign(xml, "a1", &Options::default()).unwrap_err();
    assert!(matches!(
        error,
        Error::InheritedXmlAttribute { attribute } if attribute == "xml:lang"
    ));
    let exclusive = Options::default().content_canonicalization(Canonicalization::Exclusive);
    sign(xml, "a1", &exclusive).unwrap();
}

#[test]
fn a_second_signer_co_signs_the_same_element() {
    let first = sign(DOCUMENT, "a1", &Options::default()).unwrap();
    let both = co_sign(&first, "a1", &Options::default()).unwrap();
    let at = find(&first, b"</doc>");
    assert_eq!(&both[..at], &first[..at]);
    let document = Document::open(&both).unwrap();
    assert_eq!(document.signatures().len(), 2);
    for signature in document.signatures() {
        assert_eq!(signature.references()[0].uri(), Some("#a1"));
    }
}

#[test]
fn a_co_signature_that_would_change_what_an_earlier_reference_covers_is_refused() {
    let c14n = "http://www.w3.org/2006/12/xml-c14n11";
    let reference = |id: &str| {
        format!(
            "<ds:Reference URI=\"#{id}\"><ds:Transforms><ds:Transform Algorithm=\"{c14n}\"/>\
             </ds:Transforms></ds:Reference>"
        )
    };
    let xml = format!(
        "<doc><a id=\"a1\">x</a><part id=\"p\"><b>B</b></part>\
         <ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><ds:SignedInfo>\
         <ds:CanonicalizationMethod Algorithm=\"{c14n}\"/>{}{}</ds:SignedInfo></ds:Signature></doc>",
        reference("a1"),
        reference("p")
    );
    let error = co_sign(
        xml.as_bytes(),
        "a1",
        &Options::default().insertion_point("p"),
    )
    .unwrap_err();
    assert!(
        matches!(
            error,
            Error::EarlierSignatureBroken {
                signature: 1,
                reference: 2
            }
        ),
        "{error:?}"
    );
    co_sign(xml.as_bytes(), "a1", &Options::default()).unwrap();
}

#[test]
fn an_earlier_base64_reference_that_cannot_be_decoded_is_refused() {
    let xml = "<doc><a id=\"a1\">!!!</a>\
         <ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><ds:SignedInfo>\
         <ds:Reference URI=\"#a1\"><ds:Transforms>\
         <ds:Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#base64\"/>\
         </ds:Transforms></ds:Reference></ds:SignedInfo></ds:Signature></doc>";
    let error = co_sign(xml.as_bytes(), "a1", &Options::default()).unwrap_err();
    assert!(
        matches!(
            error,
            Error::EarlierReferenceUnevaluable {
                signature: 0,
                reference: 1,
                ..
            }
        ),
        "{error:?}"
    );
}

#[test]
fn co_signing_needs_an_internally_detached_signature_over_that_element() {
    let error = co_sign(DOCUMENT, "a1", &Options::default()).unwrap_err();
    assert!(matches!(error, Error::NoInternallyDetachedSignature));
    let first = sign(DOCUMENT, "a1", &Options::default()).unwrap();
    let error = co_sign(&first, "b1", &Options::default()).unwrap_err();
    assert!(matches!(error, Error::NoInternallyDetachedSignature));
}

#[test]
fn a_reference_into_a_signature_is_refused() {
    let first = sign(DOCUMENT, "a1", &Options::default()).unwrap();
    let value = format!(
        "value-{}",
        text(&first)
            .split("Id=\"value-")
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap()
    );
    let error = co_sign(&first, &value, &Options::default()).unwrap_err();
    assert!(matches!(error, Error::TargetInsideSignature));
}

#[test]
fn autofirmas_internally_detached_signature_is_co_signed_keeping_its_bytes() {
    let xml = common::read("autofirma/xades-detached-rsa.xml");
    let id = text(&xml)
        .split("<CONTENT")
        .nth(1)
        .unwrap()
        .split("Id=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_owned();
    let both = co_sign(&xml, &id, &Options::default()).unwrap();
    let at = find(&xml, b"</AFIRMA>");
    assert_eq!(&both[..at], &xml[..at]);
    assert_eq!(Document::open(&both).unwrap().signatures().len(), 2);
}

#[test]
fn a_packaging_with_no_open_document_refuses_an_insertion_point() {
    let error = rades::xades::sign_enveloping(
        b"content",
        "text/plain",
        &common::certificate("signer-rsa"),
        RSA_SHA256,
        SigningTime::from_unix_seconds(SIGNING_TIME).unwrap(),
        &Options::default().insertion_point("p"),
    )
    .unwrap_err();
    assert!(matches!(error, Error::InsertionPointNotSupported));
}
