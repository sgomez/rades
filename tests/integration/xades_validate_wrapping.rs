//! Documents rearranged around an intact signature: what they add never passes for the signer's.
//! `oracles/dss` judges each one too.

use crate::common;
use crate::xades_validate::{NOW, altered, change, kinds, reference, sha256, time};

use common::plain_xmldsig::{DSIG, ENVELOPED, report, sign_again};
use rades::validation::{
    Context, DigestCheck, FindingKind, FormatFault, Material, Reached, SignatureReport, SignedObject,
};
use rades::xades::{Canonicalization, Document, EnvelopedForm, Options, PendingSignature};
use rades::{DigestAlgorithm, SignatureAlgorithm};

const RSA_SHA256: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);

fn complete(pending: PendingSignature) -> String {
    let value = common::sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
    String::from_utf8(pending.complete(&[value]).unwrap()).unwrap()
}

fn read(name: &str) -> String {
    String::from_utf8(common::read(&format!("xades/{name}.xml"))).unwrap()
}

/// The report of `xml`, which is the golden vector `name`.
fn judge(name: &str, xml: &str) -> SignatureReport {
    common::assert_golden(&format!("xades/{name}.xml"), xml.as_bytes());
    report(xml, &Context::new(NOW))
}

/// The one element of `text` from `start` to `end`, both included.
fn element<'a>(text: &'a str, start: &str, end: &str) -> &'a str {
    assert_eq!(text.matches(start).count(), 1, "{start}");
    let from = text.find(start).unwrap();
    let to = from + text[from..].find(end).unwrap() + end.len();
    &text[from..to]
}

fn claims_nothing(report: &SignatureReport) {
    let lacked = [
        FindingKind::NoSigningCertificateReference,
        FindingKind::NoClaimedSigningTime,
    ];
    assert_eq!(kinds(report), lacked);
    assert_eq!(report.summary().claimed_signing_time(), None);
}

/// The URI of the reference at `position` of the signature of `xml`.
fn uri(xml: &str, position: usize) -> String {
    let document = Document::open(xml.as_bytes()).unwrap();
    let signed = &document.signatures()[0].references()[position];
    signed.uri().unwrap().to_owned()
}

fn uncovered(xml: &str) -> Vec<String> {
    let document = Document::open(xml.as_bytes()).unwrap();
    let elements = document.uncovered_elements().iter();
    elements.map(|element| element.name().to_owned()).collect()
}

const FAKE: &str = "<header xml:id=\"fake\"><line>Bye, world</line></header>";

/// The content is the same octets wherever it is.
fn exclusive() -> Options {
    Options::default().content_canonicalization(Canonicalization::Exclusive)
}

/// A document whose signature is over its `header`, wherever that is, and that element.
fn internally_detached() -> (String, String) {
    let pending = Document::open(&common::read("xades/internal.xml"))
        .unwrap()
        .sign_internally_detached(
            "header",
            "text/xml",
            &common::certificate("signer-rsa"),
            RSA_SHA256,
            time(),
            &exclusive(),
        )
        .unwrap();
    let xml = complete(pending);
    let header = element(&xml, "<header", "</header>").to_owned();
    (xml, header)
}

#[test]
fn content_moved_into_the_signature_still_matches_and_what_replaces_it_is_uncovered() {
    let (xml, header) = internally_detached();
    let inside = format!("<ds:Object>{header}</ds:Object></ds:Signature>");
    let wrapped = change(&change(&xml, &header, FAKE), "</ds:Signature>", &inside);
    assert_eq!(kinds(&judge("wrapped-content-in-signature", &wrapped)), []);
    assert_eq!(uncovered(&wrapped), ["header", "section"]);
}

#[test]
fn content_moved_elsewhere_still_matches_and_what_replaces_it_is_uncovered() {
    let (xml, header) = internally_detached();
    let moved = format!("{FAKE}<wrapper>{header}</wrapper>");
    let wrapped = change(&xml, &header, &moved);
    assert_eq!(kinds(&judge("wrapped-content-elsewhere", &wrapped)), []);
    assert_eq!(uncovered(&wrapped), ["header", "section"]);
}

#[test]
fn content_under_a_repeated_identifier_is_ambiguous_whichever_comes_first() {
    let (xml, header) = internally_detached();
    let uri = uri(&xml, 0);
    let fake = FAKE.replace("fake", "header");
    let fault = FormatFault::RepeatedIdentifier { uri };
    for (name, both) in [
        ("wrapped-repeated-id", format!("{fake}{header}")),
        ("wrapped-repeated-id-after", format!("{header}{fake}")),
    ] {
        let fault = fault.clone();
        let report = judge(name, &change(&xml, &header, &both));
        assert_eq!(kinds(&report), [FindingKind::FormatFailure { fault }]);
    }
}

/// An intact signature, and its signed properties.
fn enveloping() -> (String, String) {
    let xml = read("enveloping-rsa-sha256");
    let end = "</xades:SignedProperties>";
    let properties = element(&xml, "<xades:SignedProperties", end).to_owned();
    (xml, properties)
}

/// Signed properties like `properties` with another time and another identifier.
fn fake(properties: &str) -> String {
    let later = change(properties, "T12:00:00Z", "T13:00:00Z");
    change(&later, " Id=\"xades-", " Id=\"fake-")
}

const XADES: &str = "xmlns:xades=\"http://uri.etsi.org/01903/v1.3.2#\"";

/// `signature` in a new root, before `foreign`.
fn beside(signature: &str, foreign: &str) -> String {
    let (declaration, signature) = signature.split_at(signature.find("<ds:Signature").unwrap());
    let dsig = format!("xmlns:ds=\"{DSIG}\"");
    format!("{declaration}<root {dsig}>{signature}{foreign}</root>")
}

#[test]
fn a_manifest_moved_outside_the_signature_is_not_found_nor_checked() {
    let xml = read("manifest-two");
    let holder = element(&xml, "<ds:Object><ds:Manifest", "</ds:Manifest></ds:Object>");
    let wrapped = beside(&change(&xml, holder, ""), holder);
    let report = judge("wrapped-foreign-manifest", &wrapped);
    let missing = reference(&uri(&wrapped, 0));
    assert_eq!(
        kinds(&report),
        [FindingKind::SignedDataNotFound { object: missing }]
    );
}

#[test]
fn signed_properties_that_no_reference_reaches_claim_nothing() {
    let (xml, properties) = enveloping();
    let wrapped = change(&xml, &properties, &fake(&properties));
    let foreign = properties.replacen(' ', &format!(" {XADES} "), 1);
    let wrapped = beside(&wrapped, &foreign);
    claims_nothing(&judge("wrapped-foreign-properties", &wrapped));

    // Beside those a reference does reach, in either order.
    for both in [
        [fake(&properties), properties.clone()].concat(),
        [properties.clone(), fake(&properties)].concat(),
    ] {
        let wrapped = change(&xml, &properties, &both);
        claims_nothing(&report(&wrapped, &Context::new(NOW)));
    }
}

#[test]
fn signed_properties_outside_the_signature_claim_nothing() {
    let (xml, _) = enveloping();
    let start = "<xades:QualifyingProperties";
    let holder = element(&xml, start, "</xades:QualifyingProperties>").to_owned();
    let wrapped = beside(&change(&xml, &holder, ""), &holder);
    claims_nothing(&judge("wrapped-properties-elsewhere", &wrapped));
}

#[test]
fn signed_properties_whose_reference_leaves_them_out_or_may_do_so_claim_nothing() {
    let (xml, _) = enveloping();
    let exclusive = "<ds:Transform Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\">";
    let (before, properties) = xml.split_once("Type=\"http://uri.etsi.org/01903#").unwrap();
    for algorithm in [ENVELOPED, "http://www.w3.org/TR/1999/REC-xslt-19991116"] {
        let other = format!("<ds:Transform Algorithm=\"{algorithm}\"></ds:Transform>{exclusive}");
        let properties = properties.replacen(exclusive, &other, 1);
        let xml = format!("{before}Type=\"http://uri.etsi.org/01903#{properties}");
        let report = report(&sign_again(&xml), &Context::new(NOW));
        assert_eq!(report.summary().claimed_signing_time(), None);
        assert!(kinds(&report).contains(&FindingKind::NoSigningCertificateReference));
    }
}

#[test]
fn signed_properties_reached_through_the_element_that_holds_them_count() {
    let (xml, _) = enveloping();
    let start = "<xades:QualifyingProperties";
    let holder = element(&xml, start, "</xades:QualifyingProperties>");
    let named = holder.replacen(start, &format!("{start} Id=\"q\""), 1);
    let canonical = named.replacen("Id=\"q\" ", "", 1).replacen(" Target", " Id=\"q\" Target", 1);
    // The method of the certificate digest declares `ds` in the exclusive canonical form.
    let dsig = format!(" xmlns:ds=\"{DSIG}\"");
    let canonical = canonical
        .replace("<ds:DigestMethod", &format!("<ds:DigestMethod{dsig}"))
        .replace("<ds:DigestValue", &format!("<ds:DigestValue{dsig}"));
    let document = Document::open(xml.as_bytes()).unwrap();
    let signed = document.signatures()[0].references()[1].digest_value().unwrap();
    let signed = <base64ct::Base64 as base64ct::Encoding>::encode_string(signed);
    let other = change(&xml, holder, &named);
    let other = change(&other, &uri(&xml, 1), "#q");
    let other = change(&other, &signed, &sha256(canonical.as_bytes()));
    let report = report(&sign_again(&other), &Context::new(NOW));
    assert_eq!(kinds(&report), []);
    assert_eq!(report.summary().claimed_signing_time(), Some(NOW));
}

#[test]
fn an_object_that_is_not_in_the_signature_is_not_found() {
    let (xml, _) = enveloping();
    let uri = uri(&xml, 0);
    let start = format!("<ds:Object Id=\"{}\"", &uri[1..]);
    let object = element(&xml, &start, "</ds:Object>").to_owned();
    let fake = change(&object, &format!("Id=\"{}\"", &uri[1..]), "Id=\"fake\"");
    let wrapped = change(&xml, &object, &fake);
    let missing = FindingKind::SignedDataNotFound {
        object: reference(&uri),
    };
    let elsewhere = judge("wrapped-foreign-object", &beside(&wrapped, &object));
    assert_eq!(kinds(&elsewhere), std::slice::from_ref(&missing));

    // In the signature, but in a place that is not its own objects.
    let unsigned = format!(
        "<xades:UnsignedProperties><xades:UnsignedSignatureProperties>{object}\
         </xades:UnsignedSignatureProperties></xades:UnsignedProperties>"
    );
    let end = "</xades:QualifyingProperties>";
    let in_properties = change(&wrapped, end, &format!("{unsigned}{end}"));
    let nested = format!("<ds:Object>{object}</ds:Object></ds:Signature>");
    let nested = change(&wrapped, "</ds:Signature>", &nested);
    for wrapped in [in_properties, nested] {
        let report = report(&wrapped, &Context::new(NOW));
        assert_eq!(kinds(&report), std::slice::from_ref(&missing));
    }
}

/// Czech and Slovak signers type the reference to their `KeyInfo` so.
#[test]
fn a_key_info_referenced_as_an_object_is_in_its_signature() {
    let pending = rades::xades::sign_enveloping(
        b"hello",
        "text/plain",
        &common::certificate("signer-rsa"),
        RSA_SHA256,
        time(),
        &Options::default().sign_key_info(true),
    )
    .unwrap();
    let xml = complete(pending);
    let start = format!(" URI=\"{}\"", uri(&xml, 1));
    let typed = format!(" Type=\"{DSIG}Object\"{start}");
    let typed = sign_again(&change(&xml, &start, &typed));
    let report = judge("key-info-as-object", &typed);
    assert_eq!(kinds(&report), []);
    let coverage = &report.coverage().unwrap().references()[1];
    assert!(matches!(coverage.reached(), Reached::Element(_)));
    assert_eq!(coverage.digest(), DigestCheck::Matches);
}

/// An enveloped signature of an element with an identifier, as other signers write it.
fn enveloped_by_identifier() -> String {
    let document = b"<invoice Id=\"root\"><line>Hello, world</line></invoice>";
    let pending = Document::open(document)
        .unwrap()
        .sign_enveloped(
            EnvelopedForm::Alone,
            "text/xml",
            &common::certificate("signer-rsa"),
            RSA_SHA256,
            time(),
            &exclusive(),
        )
        .unwrap();
    sign_again(&change(&complete(pending), "URI=\"\"", "URI=\"#root\""))
}

#[test]
fn content_moved_into_the_signature_it_enveloped_is_a_hash_failure() {
    let xml = enveloped_by_identifier();
    assert_eq!(kinds(&judge("enveloped-by-identifier", &xml)), []);
    let signature = element(&xml, "<ds:Signature ", "</ds:Signature>");
    let content = change(&xml, signature, "");
    let inside = format!("<ds:Object>{content}</ds:Object></ds:Signature>");
    let signature = change(signature, "</ds:Signature>", &inside);
    let wrapped = format!("<invoice Id=\"fake\"><line>Bye, world</line>{signature}</invoice>");
    assert_eq!(kinds(&judge("wrapped-enveloped-content", &wrapped)), [altered("#root")]);
}

#[test]
fn a_general_xpath_is_named_where_dss_evaluates_it() {
    let xml = enveloped_by_identifier();
    let xpath = "http://www.w3.org/TR/1999/REC-xpath-19991116";
    let enveloped = format!("<ds:Transform Algorithm=\"{ENVELOPED}\"></ds:Transform>");
    let filter = format!(
        "<ds:Transform Algorithm=\"{xpath}\"><ds:XPath>count(ancestor-or-self::ds:Signature) = 0\
         </ds:XPath></ds:Transform>"
    );
    let xml = sign_again(&change(&xml, &enveloped, &filter));
    let unsupported = FindingKind::UnsupportedAlgorithm {
        material: Material::Transform,
        algorithm: xpath.to_owned(),
    };
    assert_eq!(kinds(&judge("enveloped-general-xpath", &xml)), [unsupported]);
}

#[test]
fn a_signature_over_its_own_properties_alone_has_no_content() {
    let (xml, _) = enveloping();
    let content = element(&xml, "<ds:Reference Id=", "</ds:Reference>");
    let xml = sign_again(&change(&xml, content, ""));
    let missing = FindingKind::SignedDataNotFound {
        object: SignedObject::Content,
    };
    assert_eq!(kinds(&judge("properties-alone", &xml)), [missing]);
}

/// A signature with a content time stamp, and its signed properties.
fn stamped() -> (String, String) {
    let xml = read("enveloping-content-time-stamp");
    let end = "</xades:SignedProperties>";
    let properties = element(&xml, "<xades:SignedProperties", end).to_owned();
    (xml, properties)
}

#[test]
fn a_content_time_stamp_in_properties_that_no_reference_reaches_is_not_of_the_signature() {
    let (xml, properties) = stamped();
    let context = Context::new(NOW);
    assert_eq!(report(&xml, &context).content_time_stamps().len(), 1);
    let wrapped = change(&xml, &properties, &fake(&properties));
    assert_eq!(report(&wrapped, &context).content_time_stamps(), []);
}

#[test]
fn a_content_time_stamp_over_a_transform_that_is_not_run_names_it() {
    let (xml, _) = stamped();
    let xslt = "http://www.w3.org/TR/1999/REC-xslt-19991116";
    let transform = format!("<ds:Transforms><ds:Transform Algorithm=\"{xslt}\"></ds:Transform>");
    let xml = xml.replacen("<ds:Transforms>", &transform, 1);
    let report = report(&xml, &Context::new(NOW));
    let unsupported = FindingKind::UnsupportedAlgorithm {
        material: Material::Transform,
        algorithm: xslt.to_owned(),
    };
    let findings = report.content_time_stamps()[0].findings();
    assert!(findings.iter().any(|finding| *finding.kind() == unsupported));
}
