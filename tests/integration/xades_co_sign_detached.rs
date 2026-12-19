//! Co-signing a detached signature through `Document`: the file collects its signers.

use crate::common;

use rades::xades::{self, Detached, Document, Options, Root};
use rades::{DigestAlgorithm, Error, SignatureAlgorithm, SigningTime};

/// 2026-10-21T12:00:00Z, within the test signers' validity.
const SIGNING_TIME: u64 = 1_792_584_000;
const RSA_SHA256: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);
const ECDSA_SHA384: SignatureAlgorithm = SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha384);

fn detached() -> Vec<u8> {
    let pending = xades::sign_detached(
        &[Detached::from_bytes("hello.txt", "text/plain", b"Hello")],
        &common::certificate("signer-rsa"),
        RSA_SHA256,
        SigningTime::from_unix_seconds(SIGNING_TIME).unwrap(),
        &Options::default(),
    )
    .unwrap();
    let value = common::sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
    pending.complete(&[value]).unwrap()
}

fn co_sign(xml: &[u8], root: Root, references: &[Detached]) -> Result<Vec<u8>, Error> {
    let pending = Document::open(xml)?.co_sign_detached(
        root,
        references,
        &common::certificate("signer-ecdsa"),
        ECDSA_SHA384,
        SigningTime::from_unix_seconds(SIGNING_TIME + 3600).unwrap(),
        &Options::default(),
    )?;
    let value = common::sign_ecdsa("signer-ecdsa", &pending.data_to_sign()[0]);
    pending.complete(&[value])
}

fn sha384(bytes: &[u8]) -> Vec<u8> {
    use sha2::Digest as _;
    sha2::Sha384::digest(bytes).to_vec()
}

#[test]
fn a_co_signature_over_the_bytes_covers_the_same_content() {
    let first = detached();
    let hello = Detached::from_bytes("hello.txt", "text/plain", b"Hello");
    let signed = co_sign(&first, Root::new("signers"), &[hello]).unwrap();
    assert!(signed.ends_with(b"</ds:Signature></signers>"));
    let document = Document::open(&signed).unwrap();
    let [earlier, later] = document.signatures() else {
        panic!("two signatures");
    };
    assert_eq!(later.references()[0].uri(), earlier.references()[0].uri());
    assert_eq!(
        later.references()[0].digest_value(),
        Some(&sha384(b"Hello")[..])
    );
}

#[test]
fn a_co_signature_over_a_digest_covers_the_same_content() {
    let digest = sha384(b"Hello");
    let hello = Detached::from_digest("hello.txt", "text/plain", &digest);
    let signed = co_sign(&detached(), Root::new("signers"), &[hello]).unwrap();
    let document = Document::open(&signed).unwrap();
    let later = &document.signatures()[1];
    assert_eq!(later.references()[0].uri(), Some("hello.txt"));
    assert_eq!(later.references()[0].digest_value(), Some(&digest[..]));
}

#[test]
fn references_to_other_content_are_refused() {
    let other = Detached::from_bytes("other.txt", "text/plain", b"Hello");
    assert_eq!(
        co_sign(&detached(), Root::new("signers"), &[other]).unwrap_err(),
        Error::DetachedContentMismatch
    );
}

#[test]
fn a_document_without_a_detached_signature_is_refused() {
    let enveloping = {
        let pending = xades::sign_enveloping(
            b"Hello",
            "text/plain",
            &common::certificate("signer-rsa"),
            RSA_SHA256,
            SigningTime::from_unix_seconds(SIGNING_TIME).unwrap(),
            &Options::default(),
        )
        .unwrap();
        let value = common::sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
        pending.complete(&[value]).unwrap()
    };
    let hello = Detached::from_bytes("hello.txt", "text/plain", b"Hello");
    for xml in [&b"<doc>Hello</doc>"[..], &enveloping] {
        assert_eq!(
            co_sign(xml, Root::new("signers"), &[hello]).unwrap_err(),
            Error::NoDetachedSignature
        );
    }
}

#[test]
fn autofirmas_detached_signature_is_co_signed_in_its_root() {
    let xml = common::read("autofirma/xades-externally-detached-rsa.xml");
    let content = common::read("pki/content.txt");
    let reference = Detached::from_bytes("content.txt", "text/plain", &content);
    let signed = co_sign(&xml, Root::new("AFIRMA"), &[reference]).unwrap();
    let at = xml.len() - b"</AFIRMA>".len();
    assert_eq!(&signed[..at], &xml[..at]);
    assert!(signed.ends_with(b"</ds:Signature></AFIRMA>"));
    assert_eq!(Document::open(&signed).unwrap().signatures().len(), 2);
}
