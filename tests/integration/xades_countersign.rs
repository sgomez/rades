//! Countersigning signatures of the signer tree through `Document`, enveloped or detached.

use crate::common;

use common::countersign::{
    CANONICAL, COUNTERSIGNED, DSIG, ECDSA_SHA384, countersign, countersign_with, sign, time,
};
use rades::Error;
use rades::cades::SignerPath;
use rades::xades::{
    self, Canonicalization, CountersignatureForm, Document, EnvelopedForm, Options,
};

fn sha384(bytes: &[u8]) -> Vec<u8> {
    use sha2::Digest as _;
    sha2::Sha384::digest(bytes).to_vec()
}

/// Checks that `signed` is `xml` with `inserted` just before the last `before`.
fn assert_inserted_before(xml: &[u8], signed: &[u8], before: &str, inserted: &str) {
    let at = xml
        .windows(before.len())
        .rposition(|w| w == before.as_bytes())
        .unwrap();
    let added = signed.len() - xml.len();
    assert_eq!(&signed[..at], &xml[..at]);
    assert_eq!(&signed[at + added..], &xml[at..]);
    assert!(
        signed[at..at + added].starts_with(inserted.as_bytes()),
        "{}",
        String::from_utf8_lossy(&signed[at..at + added])
    );
}

/// The `ds:SignatureValue` element of the first signature, as written.
fn value_element(xml: &[u8]) -> String {
    let text = String::from_utf8(xml.to_vec()).unwrap();
    let start = text.find("<ds:SignatureValue").unwrap();
    let end = text[start..].find("</ds:SignatureValue>").unwrap() + start;
    text[start..end + "</ds:SignatureValue>".len()].to_owned()
}

fn assert_countersigns(countersignature: &xades::Signature, target: &xades::Signature) {
    let [reference, _properties] = countersignature.references() else {
        panic!("one reference and the signed properties one expected");
    };
    assert_eq!(
        reference.uri(),
        Some(format!("#{}", target.signature_value_id().unwrap()).as_str())
    );
    assert_eq!(reference.reference_type(), Some(COUNTERSIGNED));
}

#[test]
fn an_enveloped_countersignature_goes_in_the_targets_unsigned_signature_properties() {
    let first = sign(CANONICAL.as_bytes(), EnvelopedForm::Open);
    let options = Options::default().content_canonicalization(Canonicalization::Exclusive);
    let signed = countersign_with(
        &first,
        &[SignerPath::signer(0)],
        CountersignatureForm::Enveloped,
        &options,
    )
    .unwrap();
    assert_inserted_before(
        &first,
        &signed,
        "</xades:QualifyingProperties>",
        "<xades:UnsignedProperties><xades:UnsignedSignatureProperties>\
         <xades:CounterSignature Id=\"cs-",
    );
    let document = Document::open(&signed).unwrap();
    let [target] = document.signatures() else {
        panic!("one signature expected at the root of the tree");
    };
    let [countersignature] = target.countersignatures() else {
        panic!("one countersignature expected");
    };
    assert_countersigns(countersignature, target);
    assert_eq!(countersignature.signature_algorithm(), Some(ECDSA_SHA384));
    assert_eq!(countersignature.signing_time(), Some(time(3600)));
    let reference = &countersignature.references()[0];
    assert_eq!(
        reference.transforms(),
        [xades::Transform::Canonicalization {
            method: Canonicalization::Exclusive,
            inclusive_prefixes: Vec::new(),
        }]
    );
    let canonical = value_element(&first).replacen(
        "<ds:SignatureValue ",
        &format!("<ds:SignatureValue xmlns:ds=\"{DSIG}\" "),
        1,
    );
    assert_eq!(
        reference.digest_value(),
        Some(sha384(canonical.as_bytes()).as_slice())
    );
}

#[test]
fn the_countersigned_value_is_canonicalized_where_it_stands() {
    let first = sign(CANONICAL.as_bytes(), EnvelopedForm::Open);
    let signed = countersign(&first, CountersignatureForm::Enveloped).unwrap();
    let document = Document::open(&signed).unwrap();
    let reference = &document.signatures()[0].countersignatures()[0].references()[0];
    assert_eq!(
        reference.transforms(),
        [xades::Transform::Canonicalization {
            method: Canonicalization::Inclusive11,
            inclusive_prefixes: Vec::new(),
        }]
    );
    let canonical = value_element(&first).replacen(
        "<ds:SignatureValue ",
        &format!("<ds:SignatureValue xmlns=\"urn:example\" xmlns:ds=\"{DSIG}\" "),
        1,
    );
    assert_eq!(
        reference.digest_value(),
        Some(sha384(canonical.as_bytes()).as_slice())
    );
}

#[test]
fn a_countersignature_has_no_signed_data_object_properties() {
    let first = sign(CANONICAL.as_bytes(), EnvelopedForm::Open);
    let signed =
        String::from_utf8(countersign(&first, CountersignatureForm::Detached).unwrap()).unwrap();
    assert_eq!(signed.matches("<xades:DataObjectFormat ").count(), 1);
    assert_eq!(
        signed.matches("<xades:SignedDataObjectProperties>").count(),
        1
    );
}

#[test]
fn an_enveloped_countersignature_declares_no_prefix_already_in_scope() {
    let first = sign(CANONICAL.as_bytes(), EnvelopedForm::Open);
    let signed =
        String::from_utf8(countersign(&first, CountersignatureForm::Enveloped).unwrap()).unwrap();
    let inserted = &signed[first.len() - "</xades:QualifyingProperties>".len()..];
    let inserted = &inserted[..signed.len() - first.len()];
    assert_eq!(inserted.matches("xmlns:").count(), 0, "{inserted}");
}

#[test]
fn a_detached_countersignature_goes_last_in_the_root() {
    let first = sign(CANONICAL.as_bytes(), EnvelopedForm::Open);
    let signed = countersign(&first, CountersignatureForm::Detached).unwrap();
    assert_inserted_before(&first, &signed, "</doc>", "<ds:Signature ");
    let document = Document::open(&signed).unwrap();
    let [target] = document.signatures() else {
        panic!("the detached countersignature is under its target");
    };
    let [countersignature] = target.countersignatures() else {
        panic!("one countersignature expected");
    };
    assert_countersigns(countersignature, target);
}

#[test]
fn several_targets_are_countersigned_in_one_operation_matched_by_position() {
    let first = sign(CANONICAL.as_bytes(), EnvelopedForm::Open);
    let both = {
        let pending = Document::open(&first)
            .unwrap()
            .co_sign_enveloped(
                EnvelopedForm::Open,
                "text/xml",
                &common::certificate("signer-ecdsa"),
                ECDSA_SHA384,
                time(60),
                &Options::default(),
            )
            .unwrap();
        let value = common::sign_ecdsa("signer-ecdsa", &pending.data_to_sign()[0]);
        pending.complete(&[value]).unwrap()
    };
    for form in [
        CountersignatureForm::Enveloped,
        CountersignatureForm::Detached,
    ] {
        let targets = [SignerPath::signer(1), SignerPath::signer(0)];
        let pending = Document::open(&both)
            .unwrap()
            .countersign(
                &targets,
                form,
                &common::certificate("signer-ecdsa"),
                ECDSA_SHA384,
                time(3600),
                &Options::default(),
            )
            .unwrap();
        assert_eq!(pending.data_to_sign().len(), 2);
        let one = common::sign_ecdsa("signer-ecdsa", &pending.data_to_sign()[0]);
        assert_eq!(
            pending
                .clone()
                .complete(std::slice::from_ref(&one))
                .unwrap_err(),
            Error::SignatureValueCount {
                expected: 2,
                actual: 1
            }
        );
        let two = common::sign_ecdsa("signer-ecdsa", &pending.data_to_sign()[1]);
        let signed = pending.complete(&[one, two]).unwrap();
        let document = Document::open(&signed).unwrap();
        let [first, second] = document.signatures() else {
            panic!("two signatures expected at the root of the tree");
        };
        for target in [first, second] {
            let [countersignature] = target.countersignatures() else {
                panic!("one countersignature for each target expected");
            };
            assert_countersigns(countersignature, target);
        }
        let first_id = first.countersignatures()[0].id().unwrap();
        let second_id = second.countersignatures()[0].id().unwrap();
        assert_ne!(first_id, second_id);
    }
}

#[test]
fn a_countersignature_is_countersigned() {
    let first = sign(CANONICAL.as_bytes(), EnvelopedForm::Open);
    for (inner, outer) in [
        (
            CountersignatureForm::Enveloped,
            CountersignatureForm::Enveloped,
        ),
        (
            CountersignatureForm::Enveloped,
            CountersignatureForm::Detached,
        ),
        (
            CountersignatureForm::Detached,
            CountersignatureForm::Enveloped,
        ),
        (
            CountersignatureForm::Detached,
            CountersignatureForm::Detached,
        ),
    ] {
        let once = countersign(&first, inner).unwrap();
        let twice = countersign_with(
            &once,
            &[SignerPath::signer(0).countersignature(0)],
            outer,
            &Options::default(),
        )
        .unwrap();
        let document = Document::open(&twice).unwrap();
        let [target] = document.signatures() else {
            panic!("one signature expected at the root of the tree");
        };
        let [countersignature] = target.countersignatures() else {
            panic!("one countersignature expected");
        };
        let [nested] = countersignature.countersignatures() else {
            panic!("the countersignature is countersigned");
        };
        assert_countersigns(nested, countersignature);
    }
}

#[test]
fn a_second_enveloped_countersignature_goes_after_the_first() {
    let first = sign(CANONICAL.as_bytes(), EnvelopedForm::Open);
    let once = countersign(&first, CountersignatureForm::Enveloped).unwrap();
    let twice = countersign(&once, CountersignatureForm::Enveloped).unwrap();
    assert_inserted_before(
        &once,
        &twice,
        "</xades:UnsignedSignatureProperties>",
        "<xades:CounterSignature Id=\"cs-",
    );
    assert_eq!(
        Document::open(&twice).unwrap().signatures()[0]
            .countersignatures()
            .len(),
        2
    );
}

#[test]
fn unsigned_properties_without_signature_properties_get_them_first() {
    let first = String::from_utf8(sign(CANONICAL.as_bytes(), EnvelopedForm::Open)).unwrap();
    let with_unsigned = first.replace(
        "</xades:QualifyingProperties>",
        "<xades:UnsignedProperties></xades:UnsignedProperties></xades:QualifyingProperties>",
    );
    let signed = countersign(with_unsigned.as_bytes(), CountersignatureForm::Enveloped).unwrap();
    assert_inserted_before(
        with_unsigned.as_bytes(),
        &signed,
        "</xades:UnsignedProperties>",
        "<xades:UnsignedSignatureProperties><xades:CounterSignature Id=\"cs-",
    );
}

#[test]
fn a_foreign_prefix_for_the_xades_namespace_is_declared_on_what_rades_inserts() {
    let first = String::from_utf8(sign(CANONICAL.as_bytes(), EnvelopedForm::Open)).unwrap();
    let renamed = first
        .replace("xades:", "q:")
        .replace("xmlns:xades", "xmlns:q");
    let signed = countersign(renamed.as_bytes(), CountersignatureForm::Enveloped).unwrap();
    assert_inserted_before(
        renamed.as_bytes(),
        &signed,
        "</q:QualifyingProperties>",
        "<xades:UnsignedProperties xmlns:xades=\"http://uri.etsi.org/01903/v1.3.2#\">\
         <xades:UnsignedSignatureProperties><xades:CounterSignature Id=\"cs-",
    );
    assert_eq!(
        Document::open(&signed).unwrap().signatures()[0]
            .countersignatures()
            .len(),
        1
    );
}

#[test]
fn autofirmas_and_dsss_signatures_are_countersigned() {
    for (fixture, forms) in [
        (
            "autofirma/xades-enveloped-rsa-sha512.xml",
            &[
                CountersignatureForm::Enveloped,
                CountersignatureForm::Detached,
            ][..],
        ),
        (
            "autofirma/xades-enveloped-rsa-age.xml",
            &[
                CountersignatureForm::Enveloped,
                CountersignatureForm::Detached,
            ],
        ),
        (
            "autofirma/xades-enveloping-rsa.xml",
            &[CountersignatureForm::Enveloped],
        ),
        (
            "xades-foreign/dss-enveloped-ecdsa.xml",
            &[
                CountersignatureForm::Enveloped,
                CountersignatureForm::Detached,
            ],
        ),
        (
            "xades-foreign/dss-enveloping-rsa.xml",
            &[CountersignatureForm::Enveloped],
        ),
    ] {
        let xml = common::read(fixture);
        for &form in forms {
            let signed = countersign(&xml, form).unwrap();
            let document = Document::open(&signed).unwrap();
            let target = &document.signatures()[0];
            assert_countersigns(target.countersignatures().last().unwrap(), target);
        }
    }
    for fixture in [
        "autofirma/xades-countersigned-rsa.xml",
        "xades-foreign/dss-countersigned.xml",
    ] {
        let signed = countersign_with(
            &common::read(fixture),
            &[SignerPath::signer(0).countersignature(0)],
            CountersignatureForm::Enveloped,
            &Options::default(),
        )
        .unwrap();
        let document = Document::open(&signed).unwrap();
        let countersignature = &document.signatures()[0].countersignatures()[0];
        assert_countersigns(&countersignature.countersignatures()[0], countersignature);
    }
}

#[test]
fn a_detached_signature_is_countersigned_without_its_content() {
    for fixture in [
        "xades/detached-bytes.xml",
        "autofirma/xades-externally-detached-rsa.xml",
    ] {
        let signed = countersign(&common::read(fixture), CountersignatureForm::Enveloped).unwrap();
        let document = Document::open(&signed).unwrap();
        let target = &document.signatures()[0];
        assert_countersigns(&target.countersignatures()[0], target);
    }
}

#[test]
fn a_detached_countersignature_goes_last_in_the_insertion_point() {
    let xml =
        "<doc xmlns=\"urn:example\"><line>Hello</line><signatures id=\"here\"></signatures></doc>";
    let first = sign(xml.as_bytes(), EnvelopedForm::Open);
    let signed = countersign_with(
        &first,
        &[SignerPath::signer(0)],
        CountersignatureForm::Detached,
        &Options::default().insertion_point("here"),
    )
    .unwrap();
    assert_inserted_before(&first, &signed, "</signatures>", "<ds:Signature ");
    let document = Document::open(&signed).unwrap();
    assert_countersigns(
        &document.signatures()[0].countersignatures()[0],
        &document.signatures()[0],
    );
}
