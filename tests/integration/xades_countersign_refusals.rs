//! What countersigning refuses, before any data to sign or by the before-and-after rule.

use crate::common;

use common::countersign::{
    CANONICAL, DSIG, ECDSA_SHA384, countersign, countersign_with, enveloping, sign, time,
};
use rades::Error;
use rades::cades::SignerPath;
use rades::xades::{Canonicalization, CountersignatureForm, Document, EnvelopedForm, Options};

#[test]
fn an_empty_unsigned_properties_element_is_refused() {
    let first = String::from_utf8(sign(CANONICAL.as_bytes(), EnvelopedForm::Open)).unwrap();
    let empty = first.replace(
        "</xades:QualifyingProperties>",
        "<xades:UnsignedProperties/></xades:QualifyingProperties>",
    );
    assert_eq!(
        countersign(empty.as_bytes(), CountersignatureForm::Enveloped).unwrap_err(),
        Error::EmptyElement {
            element: "xades:UnsignedProperties".to_owned()
        }
    );
}

#[test]
fn a_target_whose_signature_value_has_no_id_is_refused() {
    let first = String::from_utf8(sign(CANONICAL.as_bytes(), EnvelopedForm::Open)).unwrap();
    let start = first.find("<ds:SignatureValue Id=\"").unwrap();
    let end = first[start..].find('>').unwrap() + start;
    let without = format!("{}<ds:SignatureValue{}", &first[..start], &first[end..]);
    for form in [
        CountersignatureForm::Detached,
        CountersignatureForm::Enveloped,
    ] {
        assert_eq!(
            countersign(without.as_bytes(), form).unwrap_err(),
            Error::SignatureValueWithoutId
        );
    }
}

#[test]
fn a_target_whose_signature_value_id_is_repeated_is_refused() {
    let first = String::from_utf8(sign(CANONICAL.as_bytes(), EnvelopedForm::Open)).unwrap();
    let id = Document::open(first.as_bytes()).unwrap().signatures()[0]
        .signature_value_id()
        .unwrap()
        .to_owned();
    let repeated = first.replacen("<line>", &format!("<line Id=\"{id}\">"), 1);
    assert_eq!(
        countersign(repeated.as_bytes(), CountersignatureForm::Enveloped).unwrap_err(),
        Error::RepeatedId { id }
    );
}

#[test]
fn a_target_without_qualifying_properties_has_no_place_for_an_enveloped_countersignature() {
    let plain = format!(
        "<doc xmlns=\"urn:example\"><ds:Signature xmlns:ds=\"{DSIG}\"><ds:SignedInfo>\
         </ds:SignedInfo><ds:SignatureValue Id=\"v\">AAAA</ds:SignatureValue></ds:Signature></doc>"
    );
    assert_eq!(
        countersign(plain.as_bytes(), CountersignatureForm::Enveloped).unwrap_err(),
        Error::NoQualifyingProperties
    );
    let signed = countersign(plain.as_bytes(), CountersignatureForm::Detached).unwrap();
    assert_eq!(
        Document::open(&signed).unwrap().signatures()[0]
            .countersignatures()
            .len(),
        1
    );
}

#[test]
fn a_signature_at_the_root_has_no_place_for_a_detached_countersignature() {
    let enveloping = enveloping();
    assert_eq!(
        countersign(&enveloping, CountersignatureForm::Detached).unwrap_err(),
        Error::RootIsSignature
    );
    let signed = countersign(&enveloping, CountersignatureForm::Enveloped).unwrap();
    assert_eq!(
        Document::open(&signed).unwrap().signatures()[0]
            .countersignatures()
            .len(),
        1
    );
}

#[test]
fn targets_are_checked_before_any_data_to_sign() {
    let first = sign(CANONICAL.as_bytes(), EnvelopedForm::Open);
    let form = CountersignatureForm::Enveloped;
    let options = Options::default();
    assert_eq!(
        countersign_with(&first, &[], form, &options).unwrap_err(),
        Error::NoCountersignatureTarget
    );
    assert_eq!(
        countersign_with(
            &first,
            &[SignerPath::signer(0), SignerPath::signer(0)],
            form,
            &options
        )
        .unwrap_err(),
        Error::RepeatedCountersignatureTarget
    );
    assert_eq!(
        countersign_with(&first, &[SignerPath::signer(1)], form, &options).unwrap_err(),
        Error::SignerNotFound {
            signer: 1,
            signers: 1
        }
    );
    assert_eq!(
        countersign_with(
            &first,
            &[SignerPath::signer(0).countersignature(0)],
            form,
            &options
        )
        .unwrap_err(),
        Error::SignerNotFound {
            signer: 0,
            signers: 0
        }
    );
    assert_eq!(
        countersign_with(
            CANONICAL.as_bytes(),
            &[SignerPath::signer(0)],
            form,
            &options
        )
        .unwrap_err(),
        Error::SignerNotFound {
            signer: 0,
            signers: 0
        }
    );
}

#[test]
fn earlier_signatures_are_protected_by_the_before_and_after_rule() {
    let alone = sign(CANONICAL.as_bytes(), EnvelopedForm::Alone);
    assert_eq!(
        countersign(&alone, CountersignatureForm::Detached).unwrap_err(),
        Error::EarlierSignatureBroken {
            signature: 1,
            reference: 1
        }
    );
    let signed = countersign(&alone, CountersignatureForm::Enveloped).unwrap();
    assert_eq!(
        Document::open(&signed).unwrap().signatures()[0]
            .countersignatures()
            .len(),
        1
    );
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
    for form in [
        CountersignatureForm::Enveloped,
        CountersignatureForm::Detached,
    ] {
        assert_eq!(
            countersign(archived.as_bytes(), form).unwrap_err(),
            Error::ArchiveTimeStamp
        );
    }
}

#[test]
fn an_inherited_xml_attribute_over_the_value_is_refused_unless_exclusive() {
    let lang = "<doc xmlns=\"urn:example\" xml:lang=\"en\"><line>Hello</line></doc>";
    let first = sign(lang.as_bytes(), EnvelopedForm::Open);
    let target = [SignerPath::signer(0)];
    let form = CountersignatureForm::Enveloped;
    assert_eq!(
        countersign_with(&first, &target, form, &Options::default()).unwrap_err(),
        Error::InheritedXmlAttribute {
            attribute: "xml:lang".to_owned()
        }
    );
    let exclusive = Options::default().content_canonicalization(Canonicalization::Exclusive);
    countersign_with(&first, &target, form, &exclusive).unwrap();
}

#[test]
fn a_countersignature_has_no_content_to_time_stamp() {
    let first = sign(CANONICAL.as_bytes(), EnvelopedForm::Open);
    let pending = Document::open(&first)
        .unwrap()
        .countersign(
            &[SignerPath::signer(0)],
            CountersignatureForm::Enveloped,
            &common::certificate("signer-ecdsa"),
            ECDSA_SHA384,
            time(3600),
            &Options::default(),
        )
        .unwrap();
    assert_eq!(pending.content_time_stamp_data(), None);
    assert_eq!(
        pending.individual_time_stamp_data(&[0]).unwrap_err(),
        Error::NoContentToTimeStamp
    );
}

#[test]
fn an_enveloped_countersignature_has_no_insertion_point() {
    let xml = "<doc xmlns=\"urn:example\"><signatures id=\"here\"></signatures></doc>";
    let first = sign(xml.as_bytes(), EnvelopedForm::Open);
    assert_eq!(
        countersign_with(
            &first,
            &[SignerPath::signer(0)],
            CountersignatureForm::Enveloped,
            &Options::default().insertion_point("here"),
        )
        .unwrap_err(),
        Error::InsertionPointNotSupported
    );
}
