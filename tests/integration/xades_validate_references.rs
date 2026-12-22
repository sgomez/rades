//! What `xades::Document::validate` says of the references of a signature that it cannot evaluate,
//! and of a signature with none to any content.

use crate::common;

use std::time::Duration;

use common::xmldsig::{DSIG, ENVELOPED, EXCLUSIVE, plain_kinds, reference, report, signature, transform};
use rades::validation::{Context, FindingKind, FormatFault, Material, SignedObject};

const NOW: Duration = Duration::from_secs(1_792_584_000);
const C14N: &str = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";
const BASE64: &str = "http://www.w3.org/2000/09/xmldsig#base64";
const XPATH: &str = "http://www.w3.org/TR/1999/REC-xpath-19991116";
const FILTER2: &str = "http://www.w3.org/2002/06/xmldsig-filter2";
const XSLT: &str = "http://www.w3.org/TR/1999/REC-xslt-19991116";
const OOXML: &str = "http://schemas.openxmlformats.org/package/2006/RelationshipTransform";
const A: &[u8] = b"<a Id=\"a1\">Hello</a>";

fn found(xml: &str) -> Vec<FindingKind> {
    plain_kinds(&report(xml, &Context::new(NOW)))
}

/// A document with an element `a1` and a signature with `references`.
fn beside(references: &str) -> String {
    let signature = signature(references, "");
    format!("<doc><a Id=\"a1\">Hello</a>{signature}</doc>")
}

fn enveloping(references: &str, objects: &str) -> String {
    signature(references, objects)
}

fn object(uri: &str) -> SignedObject {
    let uri = uri.to_owned();
    SignedObject::Reference { uri }
}

fn missing(uri: &str) -> FindingKind {
    let object = object(uri);
    FindingKind::SignedDataNotFound { object }
}

fn altered(uri: &str) -> FindingKind {
    let object = object(uri);
    FindingKind::HashFailure { object }
}

fn unsupported(algorithm: &str) -> FindingKind {
    FindingKind::UnsupportedAlgorithm {
        material: Material::Transform,
        algorithm: algorithm.to_owned(),
    }
}

const NO_CONTENT: FindingKind = FindingKind::SignedDataNotFound {
    object: SignedObject::Content,
};

fn xpath(expression: &str) -> String {
    transform(XPATH, &format!("<ds:XPath>{expression}</ds:XPath>"))
}

fn filter2(filter: &str, expression: &str) -> String {
    let step = format!("<f:XPath xmlns:f=\"{FILTER2}\" Filter=\"{filter}\">{expression}</f:XPath>");
    transform(FILTER2, &step)
}

#[test]
fn a_reference_to_nothing_is_not_found_by_its_uri() {
    for uri in [
        "#missing",
        "#xpointer(id('missing'))",
        "#xpointer(//a)",
        "a.xml",
        "http://example.com/a.xml",
    ] {
        let xml = beside(&reference(&format!("URI=\"{uri}\""), "", A));
        assert_eq!(found(&xml), [missing(uri)], "{uri}");
    }
}

#[test]
fn a_reference_to_a_repeated_identifier_is_a_format_failure() {
    for uri in ["#a1", "#xpointer(id('a1'))"] {
        let xml = beside(&reference(&format!("URI=\"{uri}\""), "", A));
        assert_eq!(found(&xml), [], "{uri}");
        let fault = FormatFault::RepeatedIdentifier {
            uri: uri.to_owned(),
        };
        for repeated in ["<a Id=\"a1\">Hello</a>", "<b xml:id=\"a1\"/>"] {
            let xml = xml.replace("<doc>", &format!("<doc>{repeated}"));
            let fault = fault.clone();
            assert_eq!(found(&xml), [FindingKind::FormatFailure { fault }], "{uri}");
        }
    }
}

#[test]
fn a_transform_rades_does_not_run_is_named_and_the_content_is_not_called_altered() {
    let relationship = "<m:RelationshipReference \
        xmlns:m=\"http://schemas.openxmlformats.org/package/2006/digital-signature\" \
        SourceId=\"rId1\"></m:RelationshipReference>";
    let every_signature = "/descendant::ds:Signature";
    let two_steps = format!(
        "<f:XPath xmlns:f=\"{FILTER2}\" Filter=\"subtract\">{every_signature}</f:XPath>\
         <f:XPath xmlns:f=\"{FILTER2}\" Filter=\"union\">id('a1')</f:XPath>"
    );
    for (transforms, algorithm) in [
        (transform(XSLT, ""), XSLT),
        (transform(OOXML, relationship), OOXML),
        (transform("urn:example:unknown", ""), "urn:example:unknown"),
        (transform("", ""), ""),
        (xpath("ancestor-or-self::a"), XPATH),
        (xpath("not(ancestor-or-self::a:Signature)"), XPATH),
        (transform(XPATH, ""), XPATH),
        (filter2("intersect", every_signature), FILTER2),
        (filter2("subtract", "/descendant::a"), FILTER2),
        (transform(FILTER2, &two_steps), FILTER2),
        (transform(FILTER2, ""), FILTER2),
        // Where no signature encloses what it filters, it has no meaning.
        ([transform(C14N, ""), transform(ENVELOPED, "")].concat(), ENVELOPED),
    ] {
        let xml = beside(&reference("URI=\"\"", &transforms, A));
        assert_eq!(found(&xml), [unsupported(algorithm)], "{transforms}");
    }
}

#[test]
fn the_known_spellings_of_leaving_out_the_signatures_are_evaluated() {
    let without = b"<doc><a Id=\"a1\">Hello</a></doc>";
    for transforms in [
        transform(ENVELOPED, ""),
        xpath("not(ancestor-or-self::ds:Signature)"),
        filter2("subtract", "/descendant::ds:Signature"),
        filter2("subtract", "/*/ds:Signature"),
        filter2("subtract", "/descendant::*[name()='ds:Signature']"),
    ] {
        let xml = beside(&reference("URI=\"\"", &transforms, without));
        assert_eq!(found(&xml), [], "{transforms}");
        let other = xml.replace(">Hello<", ">Jello<");
        assert_eq!(found(&other), [altered("")], "{transforms}");
    }
}

#[test]
fn a_transform_that_cannot_read_what_it_is_given_says_whether_that_was_altered() {
    let decoded = transform(BASE64, "");
    let read = [decoded.clone(), transform(EXCLUSIVE, "")].concat();
    // `<b></b>`, `<b>`, and `<!DOCTYPE b><b/>`, which rades does not read.
    let (whole, cut, refused) = ("PGI+PC9iPg==", "PGI+", "PCFET0NUWVBFIGI+PGIvPg==");
    for (transforms, octets, text, expected) in [
        (&decoded, &b"<b>"[..], cut, vec![]),
        (&decoded, b"<b>", "PG*+", vec![altered("#o")]),
        (&read, b"<b></b>", whole, vec![]),
        (&read, b"<b></b>", cut, vec![altered("#o")]),
        (&read, b"<b></b>", refused, vec![unsupported(EXCLUSIVE)]),
    ] {
        let objects = format!("<ds:Object Id=\"o\">{text}</ds:Object>");
        let xml = enveloping(&reference("URI=\"#o\"", transforms, octets), &objects);
        assert_eq!(found(&xml), expected, "{text}");
    }
}

#[test]
fn enveloped_signature_inside_its_own_signature_is_a_hash_failure() {
    let objects = "<ds:Object Id=\"o\">Hello</ds:Object>";
    let octets = format!("<ds:Object xmlns:ds=\"{DSIG}\" Id=\"o\">Hello</ds:Object>");
    let enveloped = transform(ENVELOPED, "");
    // Not even over the empty node set it leaves does the reference reach anything.
    for octets in [octets.as_bytes(), b""] {
        let xml = enveloping(&reference("URI=\"#o\"", &enveloped, octets), objects);
        assert_eq!(found(&xml), [altered("#o")]);
    }
    let unknown = [enveloped, transform(XSLT, "")].concat();
    let xml = enveloping(&reference("URI=\"#o\"", &unknown, b""), objects);
    assert_eq!(found(&xml), [unsupported(XSLT)]);
}

#[test]
fn a_signature_with_no_reference_to_any_content_says_so() {
    let key_info = {
        let xml = signature("", "");
        let (_, rest) = xml.split_once("<ds:KeyInfo").unwrap();
        let (rest, _) = rest.split_once("</ds:KeyInfo>").unwrap();
        format!("<ds:KeyInfo xmlns:ds=\"{DSIG}\"{rest}</ds:KeyInfo>")
    };
    let key_info = reference("URI=\"#k\"", "", key_info.as_bytes());
    assert_eq!(found(&beside("")), [NO_CONTENT]);
    assert_eq!(found(&beside(&key_info)), [NO_CONTENT]);
    let with_content = [key_info, reference("URI=\"#a1\"", "", A)].concat();
    assert_eq!(found(&beside(&with_content)), []);
}

#[test]
fn a_reference_whose_transforms_leave_nothing_reaches_no_content() {
    let all = xpath("not(ancestor-or-self::ds:Signature)");
    let filtered = reference("URI=\"\"", &all, b"");
    assert_eq!(found(&enveloping(&filtered, "")), [NO_CONTENT]);
    // An empty file is content.
    let empty = reference("URI=\"#o\"", &transform(BASE64, ""), b"");
    let xml = enveloping(&empty, "<ds:Object Id=\"o\"></ds:Object>");
    assert_eq!(found(&xml), []);
}

#[test]
fn a_reference_typed_as_an_object_or_a_manifest_only_reaches_this_signature() {
    let inside = "<ds:Object Id=\"o\"><b Id=\"b1\">Hello</b></ds:Object>";
    let inherited = format!("<b xmlns:ds=\"{DSIG}\" Id=\"b1\">Hello</b>");
    for kind in ["Object", "Manifest"] {
        let typed = |uri: &str| format!("Type=\"{DSIG}{kind}\" URI=\"{uri}\"");
        let own = reference(&typed("#b1"), "", inherited.as_bytes());
        assert_eq!(found(&enveloping(&own, inside)), []);
        let foreign = beside(&reference(&typed("#a1"), "", A));
        assert_eq!(found(&foreign), [missing("#a1")], "{kind}");
    }
}
