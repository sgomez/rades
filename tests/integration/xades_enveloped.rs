//! Enveloped XAdES B-B through `Document`: the two forms, the insertion and the refusals.

use crate::common;

use rades::xades::{self, Canonicalization, Document, EnvelopedForm, Options, XPathFilter};
use rades::{DigestAlgorithm, Error, SignatureAlgorithm, SigningTime};

/// 2026-10-21T12:00:00Z, within the test signers' validity.
const SIGNING_TIME: u64 = 1_792_584_000;
const RSA_SHA256: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);
/// Already in canonical form, so its canonical form is its bytes.
const CANONICAL: &str = "<doc xmlns=\"urn:example\"><line>Hello, world</line></doc>";

fn sign_as(
    xml: &[u8],
    form: EnvelopedForm,
    mime_type: &str,
    options: &Options,
) -> Result<Vec<u8>, Error> {
    let pending = Document::open(xml)?.sign_enveloped(
        form,
        mime_type,
        &common::certificate("signer-rsa"),
        RSA_SHA256,
        SigningTime::from_unix_seconds(SIGNING_TIME).unwrap(),
        options,
    )?;
    let value = common::sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
    pending.complete(&[value])
}

fn sign(xml: &[u8], form: EnvelopedForm, options: &Options) -> Vec<u8> {
    sign_as(xml, form, "text/xml", options).unwrap()
}

/// What was inserted at byte `at` of `xml`, checking that every other byte is kept.
fn inserted<'a>(xml: &[u8], signed: &'a [u8], at: usize) -> &'a [u8] {
    let added = signed.len() - xml.len();
    assert_eq!(&signed[..at], &xml[..at]);
    assert_eq!(&signed[at + added..], &xml[at..]);
    &signed[at..at + added]
}

fn sha256(bytes: &[u8]) -> Vec<u8> {
    use sha2::Digest as _;
    sha2::Sha256::digest(bytes).to_vec()
}

fn only_signature(xml: &[u8]) -> xades::Signature {
    let document = Document::open(xml).unwrap();
    let [signature] = document.signatures() else {
        panic!("one signature expected");
    };
    signature.clone()
}

fn content_reference(xml: &[u8]) -> xades::Reference {
    only_signature(xml).references()[0].clone()
}

fn c14n(method: Canonicalization) -> xades::Transform {
    xades::Transform::Canonicalization {
        method,
        inclusive_prefixes: Vec::new(),
    }
}

#[test]
fn the_alone_form_goes_last_in_the_root_and_digests_the_document_without_it() {
    let signed = sign(
        CANONICAL.as_bytes(),
        EnvelopedForm::Alone,
        &Options::default(),
    );
    let at = CANONICAL.find("</doc>").unwrap();
    let signature =
        String::from_utf8(inserted(CANONICAL.as_bytes(), &signed, at).to_vec()).unwrap();
    assert!(signature.starts_with("<ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\""));
    assert!(signature.ends_with("</ds:Signature>"));
    let read = only_signature(&signed);
    let content = &read.references()[0];
    assert_eq!(content.uri(), Some(""));
    assert_eq!(content.reference_type(), None);
    assert_eq!(
        content.transforms(),
        [
            xades::Transform::EnvelopedSignature,
            c14n(Canonicalization::Inclusive11)
        ]
    );
    assert_eq!(
        content.digest_value(),
        Some(sha256(CANONICAL.as_bytes()).as_slice())
    );
    assert!(signature.contains(&format!(
        "<xades:DataObjectFormat ObjectReference=\"#{}\"><xades:MimeType>text/xml</xades:MimeType>",
        content.id().unwrap()
    )));
}

#[test]
fn the_open_form_leaves_out_every_signature_with_the_fixed_filter() {
    let signed = sign(
        CANONICAL.as_bytes(),
        EnvelopedForm::Open,
        &Options::default(),
    );
    let read = only_signature(&signed);
    let content = &read.references()[0];
    assert_eq!(
        content.transforms(),
        [
            xades::Transform::XPathFilter2(vec![XPathFilter {
                filter: "subtract".to_owned(),
                expression: "/descendant::ds:Signature".to_owned(),
            }]),
            c14n(Canonicalization::Inclusive11)
        ]
    );
    assert_eq!(
        content.digest_value(),
        Some(sha256(CANONICAL.as_bytes()).as_slice())
    );
    let text = String::from_utf8(signed).unwrap();
    assert!(text.contains(
        "<ds:Transform Algorithm=\"http://www.w3.org/2002/06/xmldsig-filter2\">\
         <dsig-filter2:XPath xmlns:dsig-filter2=\"http://www.w3.org/2002/06/xmldsig-filter2\" \
         Filter=\"subtract\">/descendant::ds:Signature</dsig-filter2:XPath></ds:Transform>"
    ));
}

#[test]
fn the_content_canonicalization_is_one_of_the_three_without_comments() {
    let xml = "<doc xmlns=\"urn:example\" xmlns:unused=\"urn:unused\"><line>Hello</line></doc>";
    for (method, canonical) in [
        (Canonicalization::Inclusive10, xml),
        (Canonicalization::Inclusive11, xml),
        (
            Canonicalization::Exclusive,
            "<doc xmlns=\"urn:example\"><line>Hello</line></doc>",
        ),
    ] {
        let options = Options::default().content_canonicalization(method);
        let content = &content_reference(&sign(xml.as_bytes(), EnvelopedForm::Alone, &options));
        assert_eq!(content.transforms()[1], c14n(method));
        assert_eq!(
            content.digest_value(),
            Some(sha256(canonical.as_bytes()).as_slice()),
            "{method:?}"
        );
    }
    for method in [
        Canonicalization::Inclusive10WithComments,
        Canonicalization::Inclusive11WithComments,
        Canonicalization::ExclusiveWithComments,
    ] {
        let options = Options::default().content_canonicalization(method);
        let error = sign_as(xml.as_bytes(), EnvelopedForm::Open, "text/xml", &options).unwrap_err();
        assert_eq!(error, Error::CanonicalizationWithComments);
    }
}

#[test]
fn the_content_is_canonicalized_after_leaving_the_signature_out() {
    let xml = "<?xml version=\"1.0\"?>\n<!-- a -->\n<doc   b='2' a=\"1\"><e/>\r\n</doc>\n";
    let canonical = "<doc a=\"1\" b=\"2\"><e></e>\n</doc>";
    for form in [EnvelopedForm::Alone, EnvelopedForm::Open] {
        let signed = sign(xml.as_bytes(), form, &Options::default());
        let content = &content_reference(&signed);
        assert_eq!(
            content.digest_value(),
            Some(sha256(canonical.as_bytes()).as_slice())
        );
        inserted(xml.as_bytes(), &signed, xml.find("</doc>").unwrap());
    }
}

#[test]
fn an_empty_root_gets_a_start_and_an_end_tag() {
    let xml = "<?xml version=\"1.0\"?><r a=\"1\" />";
    let signed = String::from_utf8(sign(
        xml.as_bytes(),
        EnvelopedForm::Alone,
        &Options::default(),
    ))
    .unwrap();
    assert!(signed.starts_with("<?xml version=\"1.0\"?><r a=\"1\" ><ds:Signature "));
    assert!(signed.ends_with("</ds:Signature></r>"));
    let content = &content_reference(signed.as_bytes());
    assert_eq!(
        content.digest_value(),
        Some(sha256(b"<r a=\"1\"></r>").as_slice())
    );
}

fn utf16le(text: &str) -> Vec<u8> {
    std::iter::once(0xFEFF)
        .chain(text.encode_utf16())
        .flat_map(u16::to_le_bytes)
        .collect()
}

#[test]
fn what_rades_inserts_is_in_the_documents_encoding() {
    let text = "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\n<carta>Hola, señor</carta>\n";
    let xml = utf16le(text);
    let signed = sign(&xml, EnvelopedForm::Open, &Options::default());
    let at = utf16le(&text[..text.find("</carta>").unwrap()]).len();
    let fragment: Vec<u16> = inserted(&xml, &signed, at)
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    let fragment = String::from_utf16(&fragment).unwrap();
    assert!(fragment.starts_with("<ds:Signature ") && fragment.ends_with("</ds:Signature>"));
    let content = &content_reference(&signed);
    assert_eq!(
        content.digest_value(),
        Some(sha256("<carta>Hola, señor</carta>".as_bytes()).as_slice())
    );
}

#[test]
fn what_an_eight_bit_encoding_cannot_hold_is_written_as_a_character_reference() {
    let text = "<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><carta>Hola, se\u{f1}or</carta>";
    let xml: Vec<u8> = text.chars().map(|c| u8::try_from(c).unwrap()).collect();
    let signed = sign_as(
        &xml,
        EnvelopedForm::Alone,
        "text/xml; note=\"€ñ\"",
        &Options::default(),
    )
    .unwrap();
    let at = text.find("</carta>").unwrap();
    let fragment = inserted(&xml, &signed, at);
    let fragment: String = fragment.iter().map(|&b| char::from(b)).collect();
    assert!(
        fragment.contains("<xades:MimeType>text/xml; note=\"&#x20AC;\u{f1}\"</xades:MimeType>")
    );
    let content = &content_reference(&signed);
    assert_eq!(
        content.digest_value(),
        Some(sha256("<carta>Hola, señor</carta>".as_bytes()).as_slice())
    );
    let ascii = b"<?xml version=\"1.0\" encoding=\"US-ASCII\"?><carta>Hola</carta>";
    let signed = sign_as(
        ascii,
        EnvelopedForm::Alone,
        "text/xml; note=\"ñ\"",
        &Options::default(),
    )
    .unwrap();
    assert!(signed.is_ascii());
    assert!(
        String::from_utf8(signed)
            .unwrap()
            .contains("note=\"&#xF1;\"</xades:MimeType>")
    );
}

#[test]
fn an_inherited_xml_attribute_is_refused_by_name_unless_the_canonicalization_is_exclusive() {
    for (attribute, written, refused) in [
        ("xml:lang", Canonicalization::Inclusive11, true),
        ("xml:space", Canonicalization::Inclusive10, true),
        ("xml:base", Canonicalization::Inclusive11, true),
        ("xml:base", Canonicalization::Inclusive10, true),
        ("xml:lang", Canonicalization::Exclusive, false),
        ("xml:base", Canonicalization::Exclusive, false),
    ] {
        let value = if attribute == "xml:space" {
            "preserve"
        } else {
            "es"
        };
        let xml = format!("<doc {attribute}=\"{value}\"><line>Hello</line></doc>");
        let options = Options::default().signature_canonicalization(written);
        let result = sign_as(xml.as_bytes(), EnvelopedForm::Open, "text/xml", &options);
        if refused {
            assert_eq!(
                result.unwrap_err(),
                Error::InheritedXmlAttribute {
                    attribute: attribute.to_owned()
                },
                "{attribute} {written:?}"
            );
        } else {
            let signed = result.unwrap();
            assert_eq!(only_signature(&signed).canonicalization(), Some(written));
        }
    }
}

#[test]
fn a_document_that_already_holds_a_signature_is_refused() {
    // Signature wrapping: a signature hidden in the content, whose reference has two targets.
    let xml = "<doc><a Id=\"x\">Pay 1</a><w><ds:Signature \
               xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><ds:SignedInfo><ds:Reference \
               URI=\"#x\"></ds:Reference></ds:SignedInfo><a Id=\"x\">Pay 1000</a>\
               </ds:Signature></w></doc>";
    for form in [EnvelopedForm::Alone, EnvelopedForm::Open] {
        let error = sign_as(xml.as_bytes(), form, "text/xml", &Options::default()).unwrap_err();
        assert_eq!(error, Error::AlreadySigned);
    }
}

#[test]
fn an_empty_mime_type_is_refused() {
    let error = sign_as(
        CANONICAL.as_bytes(),
        EnvelopedForm::Alone,
        "",
        &Options::default(),
    )
    .unwrap_err();
    assert_eq!(error, Error::EmptyText { field: "mime type" });
}

#[test]
fn the_same_inputs_give_the_same_bytes_and_each_form_its_own_ids() {
    let alone = sign(
        CANONICAL.as_bytes(),
        EnvelopedForm::Alone,
        &Options::default(),
    );
    assert_eq!(
        alone,
        sign(
            CANONICAL.as_bytes(),
            EnvelopedForm::Alone,
            &Options::default()
        )
    );
    let open = sign(
        CANONICAL.as_bytes(),
        EnvelopedForm::Open,
        &Options::default(),
    );
    assert_ne!(only_signature(&alone).id(), only_signature(&open).id());
}

#[test]
fn reading_the_signature_returns_what_was_signed() {
    let signed = sign(
        CANONICAL.as_bytes(),
        EnvelopedForm::Open,
        &Options::default(),
    );
    let document = Document::open(&signed).unwrap();
    let [signature] = document.signatures() else {
        panic!("one signature expected");
    };
    assert_eq!(signature.signature_algorithm(), Some(RSA_SHA256));
    assert_eq!(
        signature.canonicalization(),
        Some(Canonicalization::Exclusive)
    );
    assert_eq!(signature.references().len(), 2);
    assert_eq!(document.uncovered_elements(), []);
}
