//! Co-signing the open enveloped form through `Document`, and how earlier signatures are protected.

use crate::common;

use rades::xades::{self, Canonicalization, Document, EnvelopedForm, Options};
use rades::{DigestAlgorithm, Error, SignatureAlgorithm, SigningTime};

/// 2026-10-21T12:00:00Z, within the test signers' validity.
const SIGNING_TIME: u64 = 1_792_584_000;
const RSA_SHA256: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);
const ECDSA_SHA384: SignatureAlgorithm = SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha384);
/// Already in canonical form, so its canonical form is its bytes.
const CANONICAL: &str = "<doc xmlns=\"urn:example\"><line>Hello, world</line></doc>";
const DSIG: &str = "http://www.w3.org/2000/09/xmldsig#";
const FILTER2: &str = "http://www.w3.org/2002/06/xmldsig-filter2";

fn sign(xml: &[u8], form: EnvelopedForm) -> Vec<u8> {
    let pending = Document::open(xml)
        .unwrap()
        .sign_enveloped(
            form,
            "text/xml",
            &common::certificate("signer-rsa"),
            RSA_SHA256,
            SigningTime::from_unix_seconds(SIGNING_TIME).unwrap(),
            &Options::default(),
        )
        .unwrap();
    let value = common::sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
    pending.complete(&[value]).unwrap()
}

fn co_sign_with(xml: &[u8], form: EnvelopedForm, options: &Options) -> Result<Vec<u8>, Error> {
    let pending = Document::open(xml)?.co_sign_enveloped(
        form,
        "text/xml",
        &common::certificate("signer-ecdsa"),
        ECDSA_SHA384,
        SigningTime::from_unix_seconds(SIGNING_TIME + 3600).unwrap(),
        options,
    )?;
    let value = common::sign_ecdsa("signer-ecdsa", &pending.data_to_sign()[0]);
    pending.complete(&[value])
}

fn co_sign(xml: &[u8], form: EnvelopedForm) -> Result<Vec<u8>, Error> {
    co_sign_with(xml, form, &Options::default())
}

/// Checks that `signed` is `xml` with something inserted just before its root's end tag.
fn assert_inserted_before_the_end_tag(xml: &[u8], signed: &[u8]) {
    let at = xml.windows(2).rposition(|w| w == b"</").unwrap();
    let added = signed.len() - xml.len();
    assert_eq!(&signed[..at], &xml[..at]);
    assert_eq!(&signed[at + added..], &xml[at..]);
}

fn sha384(bytes: &[u8]) -> Vec<u8> {
    use sha2::Digest as _;
    sha2::Sha384::digest(bytes).to_vec()
}

/// A document with a hand-written open signature whose `ds:SignedInfo` also holds `references`.
fn signed_by_hand(content: &str, references: &str) -> String {
    format!(
        "<doc xmlns=\"urn:example\" Id=\"d\">{content}<ds:Signature xmlns:ds=\"{DSIG}\">\
         <ds:SignedInfo><ds:Reference URI=\"\"><ds:Transforms><ds:Transform Algorithm=\"{FILTER2}\">\
         <f:XPath xmlns:f=\"{FILTER2}\" Filter=\"subtract\">/descendant::ds:Signature</f:XPath>\
         </ds:Transform></ds:Transforms></ds:Reference>{references}</ds:SignedInfo></ds:Signature></doc>"
    )
}

fn reference(uri: &str, transform: &str) -> String {
    format!(
        "<ds:Reference URI=\"{uri}\"><ds:Transforms><ds:Transform Algorithm=\"{transform}\">\
         </ds:Transform></ds:Transforms></ds:Reference>"
    )
}

#[test]
fn a_second_signer_co_signs_the_open_form_with_their_own_options() {
    let first = sign(CANONICAL.as_bytes(), EnvelopedForm::Open);
    let options = Options::default()
        .content_canonicalization(Canonicalization::Exclusive)
        .signature_canonicalization(Canonicalization::Inclusive10);
    let both = co_sign_with(&first, EnvelopedForm::Open, &options).unwrap();
    assert_inserted_before_the_end_tag(&first, &both);
    let document = Document::open(&both).unwrap();
    let [earlier, later] = document.signatures() else {
        panic!("two signatures expected");
    };
    assert_eq!(earlier, &Document::open(&first).unwrap().signatures()[0]);
    assert_eq!(later.signature_algorithm(), Some(ECDSA_SHA384));
    assert_eq!(
        later.canonicalization(),
        Some(Canonicalization::Inclusive10)
    );
    let content = &later.references()[0];
    assert_eq!(
        content.transforms()[1],
        xades::Transform::Canonicalization {
            method: Canonicalization::Exclusive,
            inclusive_prefixes: Vec::new(),
        }
    );
    assert_eq!(
        content.digest_value(),
        Some(sha384(CANONICAL.as_bytes()).as_slice())
    );
}

#[test]
fn the_co_signer_may_close_the_document_with_the_alone_form() {
    let first = sign(CANONICAL.as_bytes(), EnvelopedForm::Open);
    let closed = co_sign(&first, EnvelopedForm::Alone).unwrap();
    assert_inserted_before_the_end_tag(&first, &closed);
    assert_eq!(
        co_sign(&closed, EnvelopedForm::Open).unwrap_err(),
        Error::EarlierSignatureBroken {
            signature: 2,
            reference: 1
        }
    );
}

#[test]
fn a_document_signed_with_enveloped_signature_alone_is_refused() {
    let alone = sign(CANONICAL.as_bytes(), EnvelopedForm::Alone);
    for form in [EnvelopedForm::Alone, EnvelopedForm::Open] {
        assert_eq!(
            co_sign(&alone, form).unwrap_err(),
            Error::EarlierSignatureBroken {
                signature: 1,
                reference: 1
            }
        );
    }
}

#[test]
fn any_change_to_what_an_earlier_reference_covers_is_refused() {
    let exclusive = "http://www.w3.org/2001/10/xml-exc-c14n#";
    let xml = signed_by_hand("<line>Hello</line>", &reference("#d", exclusive));
    assert_eq!(
        co_sign(xml.as_bytes(), EnvelopedForm::Open).unwrap_err(),
        Error::EarlierSignatureBroken {
            signature: 1,
            reference: 2
        }
    );
    let xml = signed_by_hand("<line Id=\"l\">Hello</line>", &reference("#l", exclusive));
    let signed = co_sign(xml.as_bytes(), EnvelopedForm::Open).unwrap();
    assert_inserted_before_the_end_tag(xml.as_bytes(), &signed);
}

#[test]
fn an_earlier_reference_that_cannot_be_evaluated_is_refused() {
    let xslt = "http://www.w3.org/TR/1999/REC-xslt-19991116";
    let exclusive = "http://www.w3.org/2001/10/xml-exc-c14n#";
    for (content, references, reason) in [
        (
            "<line Id=\"l\">Hello</line>",
            reference("#l", xslt),
            format!("unknown transform {xslt}"),
        ),
        (
            "<line Id=\"l\">Hello</line><line Id=\"l\">Bye</line>",
            reference("#l", exclusive),
            "several elements have the identifier \"l\"".to_owned(),
        ),
        (
            "<line>Hello</line>",
            reference("other.xml", exclusive),
            "external reference \"other.xml\"".to_owned(),
        ),
    ] {
        let xml = signed_by_hand(content, &references);
        assert_eq!(
            co_sign(xml.as_bytes(), EnvelopedForm::Open).unwrap_err(),
            Error::EarlierReferenceUnevaluable {
                signature: 1,
                reference: 2,
                reason
            }
        );
    }
}

#[test]
fn a_signature_with_an_archive_time_stamp_is_refused() {
    let first = String::from_utf8(sign(CANONICAL.as_bytes(), EnvelopedForm::Open)).unwrap();
    let archived = first.replace(
        "</xades:QualifyingProperties>",
        "<xades:UnsignedProperties><xades:UnsignedSignatureProperties>\
         <xadesv141:ArchiveTimeStamp xmlns:xadesv141=\"http://uri.etsi.org/01903/v1.4.1#\">\
         </xadesv141:ArchiveTimeStamp></xades:UnsignedSignatureProperties>\
         </xades:UnsignedProperties></xades:QualifyingProperties>",
    );
    assert_eq!(
        co_sign(archived.as_bytes(), EnvelopedForm::Open).unwrap_err(),
        Error::ArchiveTimeStamp
    );
}

#[test]
fn a_document_without_an_enveloped_signature_is_refused() {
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
    for xml in [CANONICAL.as_bytes(), &enveloping] {
        assert_eq!(
            co_sign(xml, EnvelopedForm::Open).unwrap_err(),
            Error::NoEnvelopedSignature
        );
    }
}

#[test]
fn autofirmas_enveloped_signatures_are_co_signed() {
    for fixture in [
        "autofirma/xades-enveloped-rsa-sha512.xml",
        "autofirma/xades-enveloped-rsa-age.xml",
    ] {
        let xml = common::read(fixture);
        let signed = co_sign(&xml, EnvelopedForm::Open).unwrap();
        assert_inserted_before_the_end_tag(&xml, &signed);
        assert_eq!(Document::open(&signed).unwrap().signatures().len(), 2);
    }
}
