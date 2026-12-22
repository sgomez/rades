//! What `xades::Document::validate` finds of the references to documents outside the signature.

use crate::common;
use crate::xades_validate::{NOW, altered, between, change, kinds, reference, sha256, time};

use rades::jades::Reference;
use rades::validation::{Context, FindingKind, SignedObject};
use rades::xades::{self, Detached, Document, Options};
use rades::{DigestAlgorithm, SignatureAlgorithm};

const HELLO: &[u8] = b"hello";
const DATA: &[u8] = b"data";

fn detached(objects: &[(&str, &[u8])]) -> String {
    let objects: Vec<_> = objects
        .iter()
        .map(|(uri, content)| Detached::from_bytes(uri, "text/plain", content))
        .collect();
    let pending = xades::sign_detached(
        &objects,
        &common::certificate("signer-rsa"),
        SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256),
        time(),
        &Options::default(),
    )
    .unwrap();
    let value = common::sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
    String::from_utf8(pending.complete(&[value]).unwrap()).unwrap()
}

fn findings(xml: &str, context: &Context<'_>) -> Vec<FindingKind> {
    let report = Document::open(xml.as_bytes()).unwrap().validate(context);
    let [report] = report.signatures() else {
        panic!("one signature expected")
    };
    kinds(report)
}

fn given(xml: &str, documents: &[Reference<'_>]) -> Vec<FindingKind> {
    findings(xml, &Context::new(NOW).detached_references(documents))
}

fn only(xml: &str, content: &[u8]) -> Vec<FindingKind> {
    findings(xml, &Context::new(NOW).detached_content(content))
}

fn missing(uri: &str) -> FindingKind {
    let object = reference(uri);
    FindingKind::SignedDataNotFound { object }
}

fn unnamed() -> FindingKind {
    let object = SignedObject::Content;
    FindingKind::SignedDataNotFound { object }
}

#[test]
fn documents_are_served_by_their_uri_as_written() {
    let (hello, data) = ("a%20b.txt", "http://example.com/data?x=1&y=2");
    let xml = detached(&[(hello, HELLO), (data, DATA)]);
    let documents = [Reference::new(data, DATA), Reference::new(hello, HELLO)];
    assert_eq!(given(&xml, &documents), []);
}

#[test]
fn each_document_not_given_is_named() {
    let http = "http://example.com/data";
    let xml = detached(&[("hello.txt", HELLO), (http, DATA)]);
    assert_eq!(
        findings(&xml, &Context::new(NOW)),
        [missing("hello.txt"), missing(http)]
    );
}

#[test]
fn each_altered_document_is_named_and_the_others_still_asked_for() {
    let xml = detached(&[("hello.txt", HELLO), ("data.bin", DATA)]);
    assert_eq!(
        given(&xml, &[Reference::new("hello.txt", b"Jello")]),
        [altered("hello.txt"), missing("data.bin")]
    );
}

#[test]
fn a_single_document_needs_no_name() {
    let xml = detached(&[("hello.txt", HELLO)]);
    assert_eq!(only(&xml, HELLO), []);
    assert_eq!(only(&xml, b"Jello"), [altered("hello.txt")]);
}

#[test]
fn a_reference_without_a_uri_is_served_by_the_content() {
    let xml = change(&detached(&[("hello.txt", HELLO)]), " URI=\"hello.txt\"", "");
    assert_eq!(only(&xml, HELLO), [FindingKind::SigCryptoFailure]);
    assert_eq!(
        findings(&xml, &Context::new(NOW)),
        [unnamed(), FindingKind::SigCryptoFailure]
    );
}

#[test]
fn the_content_serves_neither_of_two_external_references() {
    let xml = detached(&[("hello.txt", HELLO), ("data.bin", DATA)]);
    let xml = change(&xml, " URI=\"hello.txt\"", "");
    let xml = change(&xml, " URI=\"data.bin\"", "");
    assert_eq!(
        only(&xml, HELLO),
        [unnamed(), unnamed(), FindingKind::SigCryptoFailure]
    );
}

/// `xml` with `transform` on its reference to `uri`, which breaks the value and nothing else.
fn transformed(xml: &str, uri: &str, transform: &str) -> String {
    let tag = between(xml, &format!(" URI=\"{uri}\""), "<ds:DigestMethod");
    assert_eq!(tag, ">");
    change(
        xml,
        &format!(" URI=\"{uri}\">"),
        &format!(
            " URI=\"{uri}\"><ds:Transforms><ds:Transform Algorithm=\"{transform}\">\
             </ds:Transform></ds:Transforms>"
        ),
    )
}

#[test]
fn the_transforms_of_a_reference_are_applied_to_the_document_given() {
    let base64 = transformed(
        &detached(&[("hello.txt", HELLO)]),
        "hello.txt",
        "http://www.w3.org/2000/09/xmldsig#base64",
    );
    assert_eq!(only(&base64, b"aGVsbG8="), [FindingKind::SigCryptoFailure]);

    let canonical = b"<a x=\"1\"></a>";
    let c14n = transformed(
        &detached(&[("a.xml", canonical)]),
        "a.xml",
        "http://www.w3.org/2001/10/xml-exc-c14n#",
    );
    assert!(c14n.contains(&sha256(canonical)));
    assert_eq!(
        only(&c14n, b"<?xml version=\"1.0\"?><a   x='1'/>"),
        [FindingKind::SigCryptoFailure]
    );
}
