//! Co-signing an enveloping signature through `Document`: both go in a new root.

use crate::common;

use rades::xades::{self, Canonicalization, Document, Options, Root};
use rades::{DigestAlgorithm, Error, SignatureAlgorithm, SigningTime};

/// 2026-10-21T12:00:00Z, within the test signers' validity.
const SIGNING_TIME: u64 = 1_792_584_000;
const RSA_SHA256: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);
const ECDSA_SHA384: SignatureAlgorithm = SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha384);
const DECLARATION: &[u8] = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n";

fn enveloping(options: &Options) -> Vec<u8> {
    let pending = xades::sign_enveloping(
        b"Hello",
        "text/plain",
        &common::certificate("signer-rsa"),
        RSA_SHA256,
        SigningTime::from_unix_seconds(SIGNING_TIME).unwrap(),
        options,
    )
    .unwrap();
    let value = common::sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
    pending.complete(&[value]).unwrap()
}

fn co_sign(xml: &[u8], root: Root) -> Result<Vec<u8>, Error> {
    let pending = Document::open(xml)?.co_sign_enveloping(
        root,
        &common::certificate("signer-ecdsa"),
        ECDSA_SHA384,
        SigningTime::from_unix_seconds(SIGNING_TIME + 3600).unwrap(),
        &Options::default(),
    )?;
    let value = common::sign_ecdsa("signer-ecdsa", &pending.data_to_sign()[0]);
    pending.complete(&[value])
}

#[test]
fn both_signatures_are_wrapped_in_the_new_root_after_the_declaration() {
    let first = enveloping(&Options::default());
    let signed = co_sign(&first, Root::new("signers")).unwrap();
    let body = &first[DECLARATION.len()..];
    let wrapped = [DECLARATION, b"<signers>", body].concat();
    assert!(signed.starts_with(&wrapped));
    assert!(signed.ends_with(b"</ds:Signature></signers>"));
    let document = Document::open(&signed).unwrap();
    assert_eq!(document.signatures().len(), 2);
}

#[test]
fn the_co_signature_references_the_first_object_without_a_type() {
    let first = enveloping(&Options::default());
    let signed = co_sign(&first, Root::new("signers")).unwrap();
    let document = Document::open(&signed).unwrap();
    let [earlier, later] = document.signatures() else {
        panic!("two signatures");
    };
    let object = &earlier.references()[0];
    let reference = &later.references()[0];
    assert_eq!(reference.uri(), object.uri());
    assert!(reference.uri().unwrap().starts_with("#o-"));
    assert_eq!(reference.reference_type(), None);
    assert_eq!(reference.digest_value(), Some(&sha384(b"Hello")[..]));
    let text = String::from_utf8(signed).unwrap();
    assert!(text.contains("<xades:MimeType>text/plain</xades:MimeType>"));
}

#[test]
fn a_new_root_that_declares_a_default_namespace_is_refused() {
    let first = enveloping(&Options::default());
    assert_eq!(
        co_sign(&first, Root::in_namespace("signers", "urn:example")).unwrap_err(),
        Error::DefaultNamespaceRoot
    );
}

#[test]
fn a_prefixed_root_in_a_namespace_wraps_an_exclusive_signature() {
    let first = enveloping(&Options::default());
    let signed = co_sign(&first, Root::in_namespace("s:signers", "urn:example")).unwrap();
    assert!(
        signed.starts_with(
            &[
                DECLARATION,
                b"<s:signers xmlns:s=\"urn:example\"><ds:Signature"
            ]
            .concat()
        )
    );
    assert!(signed.ends_with(b"</s:signers>"));
}

#[test]
fn a_root_that_would_change_an_earlier_signed_info_is_refused() {
    let inclusive = Options::default().signature_canonicalization(Canonicalization::Inclusive10);
    let first = enveloping(&inclusive);
    assert_eq!(
        co_sign(&first, Root::in_namespace("s:signers", "urn:example")).unwrap_err(),
        Error::EarlierSignedInfoBroken { signature: 1 }
    );
}

#[test]
fn a_root_name_that_is_not_one_name_is_refused() {
    let first = enveloping(&Options::default());
    for name in ["", "a b=\"c\"", "signers ", "1st", "a><b", "u:signers"] {
        assert_eq!(
            co_sign(&first, Root::new(name)).unwrap_err(),
            Error::InvalidRoot {
                name: name.to_owned()
            },
            "{name}"
        );
    }
}

#[test]
fn a_third_signer_joins_the_root_that_holds_the_signatures() {
    let first = enveloping(&Options::default());
    let second = co_sign(&first, Root::new("signers")).unwrap();
    let third = co_sign(&second, Root::new("signers")).unwrap();
    let at = second.len() - b"</signers>".len();
    assert_eq!(&third[..at], &second[..at]);
    assert!(third.ends_with(b"</signers>"));
    assert_eq!(Document::open(&third).unwrap().signatures().len(), 3);
    assert_eq!(
        co_sign(&second, Root::new("other")).unwrap_err(),
        Error::RootMismatch {
            found: "signers".to_owned()
        }
    );
}

#[test]
fn a_document_without_an_enveloping_signature_is_refused() {
    let detached = {
        let pending = xades::sign_detached(
            &[xades::Detached::from_bytes(
                "hello.txt",
                "text/plain",
                b"Hello",
            )],
            &common::certificate("signer-rsa"),
            RSA_SHA256,
            SigningTime::from_unix_seconds(SIGNING_TIME).unwrap(),
            &Options::default(),
        )
        .unwrap();
        let value = common::sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
        pending.complete(&[value]).unwrap()
    };
    for xml in [&b"<doc>Hello</doc>"[..], &detached] {
        assert_eq!(
            co_sign(xml, Root::new("signers")).unwrap_err(),
            Error::NoEnvelopingSignature
        );
    }
}

#[test]
fn autofirmas_enveloping_signature_is_co_signed() {
    let xml = common::read("autofirma/xades-enveloping-rsa.xml");
    let signed = co_sign(&xml, Root::new("AFIRMA")).unwrap();
    let document = Document::open(&signed).unwrap();
    let [earlier, later] = document.signatures() else {
        panic!("two signatures");
    };
    assert_eq!(later.references()[0].uri(), earlier.references()[0].uri());
    assert_eq!(later.references()[0].reference_type(), None);
}

fn sha384(bytes: &[u8]) -> Vec<u8> {
    use sha2::Digest as _;
    sha2::Sha384::digest(bytes).to_vec()
}

fn autofirma_signature() -> String {
    let xml = String::from_utf8(common::read("autofirma/xades-enveloping-rsa.xml")).unwrap();
    xml.split_once("?>").unwrap().1.to_owned()
}

#[test]
fn a_reference_to_a_child_that_is_not_an_object_is_refused() {
    let signature = autofirma_signature();
    let value = signature
        .split("<ds:SignatureValue Id=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap();
    let xml = signature.replace(
        "URI=\"#Object-920a2f1d-d2ac-4fc9-9a25-62ba5f9f8c8d\"",
        &format!("URI=\"#{value}\""),
    );
    assert_eq!(
        co_sign(xml.as_bytes(), Root::new("signers")).unwrap_err(),
        Error::NoEnvelopingSignature
    );
}

#[test]
fn an_object_that_is_not_base64_is_refused_naming_the_signature_and_reference() {
    let xml = format!(
        "<signers><x><ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"/></x>{}</signers>",
        autofirma_signature().replace("cmFkZXMgdGVzdCBjb250ZW50Cg==", "!!!")
    );
    let error = co_sign(xml.as_bytes(), Root::new("signers")).unwrap_err();
    assert!(
        matches!(
            error,
            Error::EarlierReferenceUnevaluable {
                signature: 2,
                reference: 1,
                ..
            }
        ),
        "{error:?}"
    );
}

#[test]
fn the_mime_type_comes_from_the_co_signed_signature_alone() {
    let xml = format!(
        "<signers><DataObjectFormat ObjectReference=\"#Reference-50cc12e0-7830-4c8e-bbc2-022449681f29\">\
         <MimeType>text/other</MimeType></DataObjectFormat>{}</signers>",
        autofirma_signature()
    );
    let signed = String::from_utf8(co_sign(xml.as_bytes(), Root::new("signers")).unwrap()).unwrap();
    assert_eq!(signed.matches("text/other").count(), 1, "{signed}");
    assert_eq!(
        signed.matches("<xades:MimeType>text/plain</xades:MimeType>").count(),
        2
    );
}
