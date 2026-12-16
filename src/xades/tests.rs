//! Tests of the XAdES signer that need no key: the oracle judges the signatures.

use super::existing::check_insertion;
use super::write::base64;
use super::{Document, Enveloped, Options, Signer, XadesError};
use crate::xml;
use crate::{Certificate, DigestAlgorithm, Error, SignatureAlgorithm, SigningTime};

fn certificate() -> Certificate {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/pki/signer-rsa.crt");
    Certificate::from_pem(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn signer(certificate: &Certificate, algorithm: SignatureAlgorithm) -> Signer<'_> {
    Signer {
        certificate,
        algorithm,
        time: SigningTime::from_unix_seconds(1_792_584_000).unwrap(),
    }
}

const RSA: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);

#[test]
fn base64_pads() {
    assert_eq!(base64(b""), "");
    assert_eq!(base64(b"f"), "Zg==");
    assert_eq!(base64(b"fo"), "Zm8=");
    assert_eq!(base64(b"foo"), "Zm9v");
    assert_eq!(base64(b"foobar"), "Zm9vYmFy");
}

#[test]
fn ecdsa_values_become_fixed_width() {
    // r = 1, s = 0x80: DER keeps them short, `r || s` pads each to the order length.
    let der = [0x30, 0x07, 0x02, 0x01, 0x01, 0x02, 0x02, 0x00, 0x80];
    let raw = crate::ecdsa::to_raw(&der, 32).unwrap();
    assert_eq!(raw.len(), 64);
    assert_eq!((raw[31], raw[63]), (1, 0x80));
}

const SIGNATURE: &str = "<ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\" Id=\"s\">\
    <ds:SignedInfo><ds:Reference URI=\"\"><ds:Transforms><ds:Transform Algorithm=\"{}\"/>\
    </ds:Transforms></ds:Reference></ds:SignedInfo></ds:Signature>";

fn with_transform(algorithm: &str) -> xml::Document {
    let signature = SIGNATURE.replace("{}", algorithm);
    xml::Document::parse(format!("<r><a id=\"a\"/>{signature}</r>").as_bytes()).unwrap()
}

#[test]
fn an_enveloped_signature_alone_refuses_anything_more() {
    let doc = with_transform("http://www.w3.org/2000/09/xmldsig#enveloped-signature");
    let error = check_insertion(&doc, doc.root(), true).unwrap_err();
    assert!(matches!(error, Error::Xades(XadesError::WouldBreak(id)) if id == "s"));
    let signature = doc.find_id("s").unwrap();
    check_insertion(&doc, signature, false).unwrap();
}

#[test]
fn a_signature_that_omits_signatures_accepts_another() {
    let doc = xml::Document::parse(
        "<r><ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\" Id=\"s\"><ds:SignedInfo>\
         <ds:Reference URI=\"\"><ds:Transforms><ds:Transform Algorithm=\"http://www.w3.org/2002/06/xmldsig-filter2\">\
         <f:XPath xmlns:f=\"http://www.w3.org/2002/06/xmldsig-filter2\" Filter=\"subtract\">/descendant::ds:Signature</f:XPath>\
         </ds:Transform></ds:Transforms></ds:Reference></ds:SignedInfo></ds:Signature></r>"
            .as_bytes(),
    )
    .unwrap();
    check_insertion(&doc, doc.root(), true).unwrap();
    assert!(check_insertion(&doc, doc.root(), false).is_err());
}

#[test]
fn only_the_root_may_be_opened() {
    let certificate = certificate();
    let options = Options::default().parent("slot");
    let document = Document::open(b"<doc><slot id=\"slot\"/></doc>").unwrap();
    let error = document
        .sign(Enveloped::Open, signer(&certificate, RSA), &options)
        .unwrap_err();
    assert!(matches!(error, Error::Xades(XadesError::EmptyElement(_))));
    Document::open(b"<r/>")
        .unwrap()
        .sign(
            Enveloped::Alone,
            signer(&certificate, RSA),
            &Options::default(),
        )
        .unwrap();
}

#[test]
fn phase_one_is_reproducible_and_ids_avoid_the_document() {
    let certificate = certificate();
    let document = Document::open(b"<doc><a id=\"a\">x</a></doc>").unwrap();
    let sign = || {
        document
            .sign(
                Enveloped::Element("a"),
                signer(&certificate, RSA),
                &Options::default(),
            )
            .unwrap()
    };
    let (first, second) = (sign(), sign());
    assert_eq!(first.data_to_sign(), second.data_to_sign());
    let free = super::draft::derive_id(None, &[b"inputs"]);
    let doc = xml::Document::parse(format!("<r id=\"{free}\"/>").as_bytes()).unwrap();
    assert_ne!(super::draft::derive_id(Some(&doc), &[b"inputs"]), free);
}

#[test]
fn rsa_with_sha3_has_no_uri() {
    let certificate = certificate();
    let algorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha3_256);
    let error = Document::open(b"<r/>")
        .unwrap()
        .sign(
            Enveloped::Alone,
            signer(&certificate, algorithm),
            &Options::default(),
        )
        .unwrap_err();
    assert!(matches!(
        error,
        Error::Xades(XadesError::UnsupportedAlgorithm(_))
    ));
}
