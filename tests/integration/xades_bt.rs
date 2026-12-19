//! Augmentation of a XAdES signature to B-T: a `SignatureTimeStamp` over its canonical
//! `ds:SignatureValue` element.

use crate::common;

use common::FixedRng;
use common::tsa::token;
use rades::DigestAlgorithm::{Sha256, Sha512};
use rades::cades::SignerPath;
use rades::time_stamp::{TimeStampError, TimeStampRequest};
use rades::xades::{Canonicalization, Document};
use rades::{DigestAlgorithm, Error};
use sha2::Digest as _;

const EXCLUSIVE: Canonicalization = Canonicalization::Exclusive;

fn enveloping() -> String {
    String::from_utf8(common::read("xades/enveloping-rsa-sha256.xml")).unwrap()
}

fn request_for(
    xml: &[u8],
    path: &SignerPath,
    canonicalization: Canonicalization,
    algorithm: DigestAlgorithm,
) -> Result<TimeStampRequest, Error> {
    Document::open(xml).unwrap().signature_time_stamp_request(
        path,
        canonicalization,
        algorithm,
        None,
        &mut FixedRng(0x91),
    )
}

fn stamp(
    xml: &[u8],
    path: &SignerPath,
    canonicalization: Canonicalization,
    algorithm: DigestAlgorithm,
    name: &str,
) -> Result<String, Error> {
    let request = request_for(xml, path, canonicalization, algorithm)?;
    Document::open(xml)
        .unwrap()
        .add_signature_time_stamp(path, canonicalization, &token(name, &request))
        .map(|bytes| String::from_utf8(bytes).unwrap())
}

fn first() -> SignerPath {
    SignerPath::signer(0)
}

fn stamped() -> String {
    stamp(
        enveloping().as_bytes(),
        &first(),
        EXCLUSIVE,
        Sha256,
        "bt-xades-enveloping",
    )
    .unwrap()
}

/// The element `<prefix:local …>…</prefix:local>` that starts at `start`.
fn element<'a>(xml: &'a str, qname: &str, start: usize) -> &'a str {
    let close = format!("</{qname}>");
    &xml[start..start + xml[start..].find(&close).unwrap() + close.len()]
}

#[test]
fn the_request_covers_the_canonical_signature_value_element() {
    let xml = enveloping();
    let value = element(
        &xml,
        "ds:SignatureValue",
        xml.find("<ds:SignatureValue").unwrap(),
    );
    let canonical = value.replacen(
        "<ds:SignatureValue",
        "<ds:SignatureValue xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"",
        1,
    );
    let request = request_for(xml.as_bytes(), &first(), EXCLUSIVE, Sha256).unwrap();
    let digest = sha2::Sha256::digest(canonical.as_bytes());
    assert!(
        request
            .as_bytes()
            .windows(digest.len())
            .any(|w| w == digest.as_slice())
    );
}

#[test]
fn the_nonce_comes_from_the_generator_so_the_same_inputs_give_the_same_request() {
    let document = Document::open(enveloping().as_bytes()).unwrap();
    let request = |seed| {
        document
            .signature_time_stamp_request(&first(), EXCLUSIVE, Sha256, None, &mut FixedRng(seed))
            .unwrap()
    };
    assert_eq!(request(1), request(1));
    assert_ne!(request(1), request(2));
}

#[test]
fn the_time_stamp_goes_in_new_unsigned_properties_after_the_signed_ones() {
    let xml = enveloping();
    let signed = stamped();
    let start = signed.find("<xades:UnsignedProperties>").unwrap();
    let inserted = element(&signed, "xades:UnsignedProperties", start);
    assert!(signed[..start].ends_with("</xades:SignedProperties>"));
    assert_eq!(
        format!("{}{}", &signed[..start], &signed[start + inserted.len()..]),
        xml
    );
    let stamp = inserted
        .strip_prefix(
            "<xades:UnsignedProperties><xades:UnsignedSignatureProperties>\
             <xades:SignatureTimeStamp Id=\"signature-time-stamp-id-",
        )
        .unwrap();
    assert!(stamp.contains(
        "<ds:CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\">\
         </ds:CanonicalizationMethod><xades:EncapsulatedTimeStamp \
         Id=\"signature-time-stamp-token-id-"
    ));
    assert!(stamp.ends_with(
        "</xades:EncapsulatedTimeStamp></xades:SignatureTimeStamp>\
         </xades:UnsignedSignatureProperties></xades:UnsignedProperties>"
    ));
    assert_eq!(stamp.matches("<xades:EncapsulatedTimeStamp ").count(), 1);
}

#[test]
fn the_token_is_written_in_base64() {
    let request = request_for(enveloping().as_bytes(), &first(), EXCLUSIVE, Sha256).unwrap();
    let token = token("bt-xades-enveloping", &request);
    let encoded = <base64ct::Base64 as base64ct::Encoding>::encode_string(token.as_bytes());
    assert!(stamped().contains(&format!("\">{encoded}</xades:EncapsulatedTimeStamp>")));
}

#[test]
fn reading_lists_the_time_stamp_as_an_unsigned_property() {
    let document = Document::open(stamped().as_bytes()).unwrap();
    let properties = document.signatures()[0].properties();
    let stamp = properties
        .iter()
        .find(|p| p.name() == "SignatureTimeStamp")
        .unwrap();
    assert!(!stamp.is_signed());
    assert_eq!(stamp.namespace(), Some("http://uri.etsi.org/01903/v1.3.2#"));
}

#[test]
fn a_second_time_stamp_goes_after_the_first() {
    let once = stamped();
    let twice = stamp(
        once.as_bytes(),
        &first(),
        EXCLUSIVE,
        Sha512,
        "bt-xades-enveloping-second",
    )
    .unwrap();
    let start = twice.find("</xades:SignatureTimeStamp>").unwrap();
    assert!(twice[start..].starts_with(
        "</xades:SignatureTimeStamp><xades:SignatureTimeStamp Id=\"signature-time-stamp-id-"
    ));
    assert_eq!(twice.matches("<xades:SignatureTimeStamp ").count(), 2);
    assert_eq!(
        twice.matches("<xades:UnsignedSignatureProperties>").count(),
        1
    );
}

#[test]
fn the_time_stamp_names_the_chosen_canonicalization() {
    let signed = stamp(
        enveloping().as_bytes(),
        &first(),
        Canonicalization::Inclusive10,
        Sha256,
        "bt-xades-enveloping-c14n10",
    )
    .unwrap();
    assert!(signed.contains(
        "<ds:CanonicalizationMethod Algorithm=\"http://www.w3.org/TR/2001/REC-xml-c14n-20010315\">\
         </ds:CanonicalizationMethod><xades:EncapsulatedTimeStamp"
    ));
}

#[test]
fn a_canonicalization_with_comments_is_refused() {
    assert_eq!(
        request_for(
            enveloping().as_bytes(),
            &first(),
            Canonicalization::ExclusiveWithComments,
            Sha256
        )
        .unwrap_err(),
        Error::CanonicalizationWithComments
    );
}

#[test]
fn existing_unsigned_properties_get_signature_properties_first() {
    let xml = enveloping().replace(
        "</xades:SignedProperties>",
        "</xades:SignedProperties><xades:UnsignedProperties>\
         <xades:UnsignedDataObjectProperties></xades:UnsignedDataObjectProperties>\
         </xades:UnsignedProperties>",
    );
    let signed = stamp(
        xml.as_bytes(),
        &first(),
        EXCLUSIVE,
        Sha256,
        "bt-xades-enveloping",
    )
    .unwrap();
    assert!(signed.contains(
        "<xades:UnsignedProperties><xades:UnsignedSignatureProperties>\
         <xades:SignatureTimeStamp Id="
    ));
    assert!(
        signed.contains("</xades:UnsignedSignatureProperties><xades:UnsignedDataObjectProperties>")
    );
}

#[test]
fn an_empty_element_tag_where_the_time_stamp_goes_is_refused() {
    let xml = enveloping().replace(
        "</xades:SignedProperties>",
        "</xades:SignedProperties><xades:UnsignedProperties/>",
    );
    assert_eq!(
        request_for(xml.as_bytes(), &first(), EXCLUSIVE, Sha256).unwrap_err(),
        Error::EmptyElement {
            element: "xades:UnsignedProperties".to_owned()
        }
    );
}

#[test]
fn a_countersignature_is_time_stamped_in_its_own_properties() {
    let xml = common::read("xades-foreign/dss-countersigned.xml");
    let path = first().countersignature(0);
    let signed = stamp(
        &xml,
        &path,
        EXCLUSIVE,
        Sha256,
        "bt-xades-dss-countersignature",
    )
    .unwrap();
    let document = Document::open(signed.as_bytes()).unwrap();
    let outer = &document.signatures()[0];
    let inner = &outer.countersignatures()[0];
    let stamps = |s: &rades::xades::Signature| {
        s.properties()
            .iter()
            .filter(|p| p.name() == "SignatureTimeStamp")
            .count()
    };
    assert_eq!((stamps(outer), stamps(inner)), (0, 1));
}

#[test]
fn a_time_stamp_joins_existing_signature_properties_with_no_declaration_in_scope() {
    let xml = common::read("xades-foreign/dss-countersigned.xml");
    let signed = stamp(
        &xml,
        &first(),
        EXCLUSIVE,
        Sha256,
        "bt-xades-dss-countersigned",
    )
    .unwrap();
    assert!(signed.contains("</xades:CounterSignature><xades:SignatureTimeStamp Id="));
}

#[test]
fn a_token_over_another_signature_value_is_refused() {
    let other = common::read("xades-foreign/dss-countersigned.xml");
    let request = request_for(&other, &first(), EXCLUSIVE, Sha256).unwrap();
    let token = token("bt-xades-dss-countersigned", &request);
    let document = Document::open(enveloping().as_bytes()).unwrap();
    assert_eq!(
        document
            .add_signature_time_stamp(&first(), EXCLUSIVE, &token)
            .unwrap_err(),
        Error::TimeStamp(TimeStampError::ImprintMismatch)
    );
}

#[test]
fn a_failing_tsa_response_is_refused() {
    let request = request_for(enveloping().as_bytes(), &first(), EXCLUSIVE, Sha256).unwrap();
    assert!(matches!(
        request.check(&common::read("tsa/refused.tsr")).unwrap_err(),
        Error::TimeStamp(TimeStampError::Refused { status: 2, .. })
    ));
}

#[test]
fn a_time_stamp_that_another_signature_covers_is_refused() {
    let xml = common::read("xades/enveloped-open-cosign-alone.xml");
    assert_eq!(
        request_for(&xml, &first(), EXCLUSIVE, Sha256).unwrap_err(),
        Error::EarlierSignatureBroken {
            signature: 2,
            reference: 1
        }
    );
    assert!(request_for(&xml, &SignerPath::signer(1), EXCLUSIVE, Sha256).is_ok());
}

#[test]
fn a_signature_with_an_archive_time_stamp_is_refused() {
    let xml = enveloping().replace(
        "</xades:SignedProperties>",
        "</xades:SignedProperties><xades:UnsignedProperties><xades:UnsignedSignatureProperties>\
         <xadesv141:ArchiveTimeStamp xmlns:xadesv141=\"http://uri.etsi.org/01903/v1.4.1#\">\
         </xadesv141:ArchiveTimeStamp></xades:UnsignedSignatureProperties>\
         </xades:UnsignedProperties>",
    );
    assert_eq!(
        request_for(xml.as_bytes(), &first(), EXCLUSIVE, Sha256).unwrap_err(),
        Error::ArchiveTimeStamp
    );
}

#[test]
fn a_signature_without_xades_properties_or_value_is_refused() {
    let dsig = "<ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><ds:SignedInfo>\
                </ds:SignedInfo>";
    let plain = format!("{dsig}<ds:SignatureValue>AAAA</ds:SignatureValue></ds:Signature>");
    assert_eq!(
        request_for(plain.as_bytes(), &first(), EXCLUSIVE, Sha256).unwrap_err(),
        Error::NoQualifyingProperties
    );
    let valueless = format!("{dsig}</ds:Signature>");
    assert_eq!(
        request_for(valueless.as_bytes(), &first(), EXCLUSIVE, Sha256).unwrap_err(),
        Error::NoSignatureValue
    );
}

#[test]
fn a_path_outside_the_signer_tree_is_refused() {
    let xml = enveloping();
    assert_eq!(
        request_for(xml.as_bytes(), &SignerPath::signer(1), EXCLUSIVE, Sha256).unwrap_err(),
        Error::SignerNotFound {
            signer: 1,
            signers: 1
        }
    );
    assert_eq!(
        request_for(
            xml.as_bytes(),
            &first().countersignature(0),
            EXCLUSIVE,
            Sha256
        )
        .unwrap_err(),
        Error::SignerNotFound {
            signer: 0,
            signers: 0
        }
    );
}

#[test]
fn a_detached_signature_over_a_digest_is_time_stamped_without_its_content() {
    let xml = common::read("xades/detached-digest.xml");
    assert!(
        stamp(
            &xml,
            &first(),
            EXCLUSIVE,
            Sha256,
            "bt-xades-detached-digest"
        )
        .is_ok()
    );
}

#[test]
fn an_inherited_xml_attribute_is_refused_unless_the_canonicalization_is_exclusive() {
    let xml = common::read("xades/enveloped-xml-lang.xml");
    assert_eq!(
        request_for(&xml, &first(), Canonicalization::Inclusive11, Sha256).unwrap_err(),
        Error::InheritedXmlAttribute {
            attribute: "xml:lang".to_owned()
        }
    );
    assert!(request_for(&xml, &first(), EXCLUSIVE, Sha256).is_ok());
}

#[test]
fn each_signature_of_a_co_signed_document_can_be_time_stamped() {
    for name in [
        "enveloping-cosign",
        "detached-bytes-cosign",
        "detached-digest-cosign",
        "autofirma-enveloping-rsa-cosign",
        "autofirma-externally-detached-rsa-cosign",
        "enveloped-open-cosign",
    ] {
        let xml = common::read(&format!("xades/{name}.xml"));
        for signer in 0..2 {
            let path = SignerPath::signer(signer);
            let request = request_for(&xml, &path, EXCLUSIVE, Sha256);
            assert!(request.is_ok(), "{name} {signer}: {request:?}");
        }
    }
}
