//! What `xades::Document::validate` says of the references of a signature that it cannot evaluate,
//! and of a signature with none to any content.

use crate::common;
use crate::xades_validate::{NOW, altered, kinds, plain_findings, reference as object};

use common::plain_xmldsig::{DSIG, ENVELOPED, EXCLUSIVE, reference, report, signature, transform};
use common::xades::XADES_132;
use rades::validation::{Context, FindingKind, FormatFault, Material, SignedObject};

const C14N: &str = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";
const BASE64: &str = "http://www.w3.org/2000/09/xmldsig#base64";
const XPATH: &str = "http://www.w3.org/TR/1999/REC-xpath-19991116";
const FILTER2: &str = "http://www.w3.org/2002/06/xmldsig-filter2";
const XSLT: &str = "http://www.w3.org/TR/1999/REC-xslt-19991116";
const OOXML: &str = "http://schemas.openxmlformats.org/package/2006/RelationshipTransform";
const SHA256: &str = "http://www.w3.org/2001/04/xmlenc#sha256";
const A: &[u8] = b"<a Id=\"a1\">Hello</a>";

/// A document with an element `a1` and a signature with `references`.
fn beside(references: &str) -> String {
    let signature = signature(references, "");
    format!("<doc><a Id=\"a1\">Hello</a>{signature}</doc>")
}

fn enveloping(references: &str, objects: &str) -> String {
    signature(references, objects)
}

fn missing(uri: &str) -> FindingKind {
    let object = object(uri);
    FindingKind::SignedDataNotFound { object }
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
        assert_eq!(plain_findings(&xml), [missing(uri)], "{uri}");
    }
}

#[test]
fn a_reference_to_a_repeated_identifier_is_a_format_failure() {
    for uri in ["#a1", "#xpointer(id('a1'))"] {
        let xml = beside(&reference(&format!("URI=\"{uri}\""), "", A));
        assert_eq!(plain_findings(&xml), [], "{uri}");
        let fault = FormatFault::RepeatedIdentifier {
            uri: uri.to_owned(),
        };
        for repeated in ["<a Id=\"a1\">Hello</a>", "<b xml:id=\"a1\"/>"] {
            let xml = xml.replace("<doc>", &format!("<doc>{repeated}"));
            let fault = fault.clone();
            assert_eq!(plain_findings(&xml), [FindingKind::FormatFailure { fault }], "{uri}");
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
        assert_eq!(plain_findings(&xml), [unsupported(algorithm)], "{transforms}");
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
        assert_eq!(plain_findings(&xml), [], "{transforms}");
        let other = xml.replace(">Hello<", ">Jello<");
        assert_eq!(plain_findings(&other), [altered("")], "{transforms}");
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
        assert_eq!(plain_findings(&xml), expected, "{text}");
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
        assert_eq!(plain_findings(&xml), [altered("#o")]);
    }
    let unknown = [enveloped, transform(XSLT, "")].concat();
    let xml = enveloping(&reference("URI=\"#o\"", &unknown, b""), objects);
    assert_eq!(plain_findings(&xml), [unsupported(XSLT)]);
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
    assert_eq!(plain_findings(&beside("")), [NO_CONTENT]);
    assert_eq!(plain_findings(&beside(&key_info)), [NO_CONTENT]);
    let with_content = [key_info, reference("URI=\"#a1\"", "", A)].concat();
    assert_eq!(plain_findings(&beside(&with_content)), []);
}

#[test]
fn a_reference_to_the_signed_properties_reaches_no_content_whatever_its_type() {
    let inside = "<x:SignedProperties Id=\"p\"></x:SignedProperties>";
    let object = format!(
        "<ds:Object><x:QualifyingProperties xmlns:x=\"{XADES_132}\">{inside}\
         </x:QualifyingProperties></ds:Object>"
    );
    let octets = format!(
        "<x:SignedProperties xmlns:ds=\"{DSIG}\" xmlns:x=\"{XADES_132}\" Id=\"p\">\
         </x:SignedProperties>"
    );
    let untyped = reference("URI=\"#p\"", "", octets.as_bytes());
    assert_eq!(plain_findings(&enveloping(&untyped, &object)), [NO_CONTENT]);
    let typed = "Type=\"http://uri.etsi.org/01903#SignedProperties\" URI=\"#missing\"";
    let dangling = reference(typed, "", b"");
    let expected = [missing("#missing"), NO_CONTENT];
    assert_eq!(plain_findings(&enveloping(&dangling, "")), expected);
}

#[test]
fn a_digest_rades_does_not_compute_is_not_called_altered() {
    let method = "urn:example:unknown";
    let unknown = reference("URI=\"#o\"", &transform(BASE64, ""), b"").replace(SHA256, method);
    let xml = enveloping(&unknown, "<ds:Object Id=\"o\">PG*+</ds:Object>");
    let unsupported = FindingKind::UnsupportedAlgorithm {
        material: Material::MessageDigest,
        algorithm: method.to_owned(),
    };
    assert_eq!(plain_findings(&xml), [unsupported]);
}

#[test]
fn a_reference_whose_transforms_leave_nothing_reaches_no_content() {
    let all = xpath("not(ancestor-or-self::ds:Signature)");
    let filtered = reference("URI=\"\"", &all, b"");
    assert_eq!(plain_findings(&enveloping(&filtered, "")), [NO_CONTENT]);
    // An empty file is content.
    let empty = reference("URI=\"#o\"", &transform(BASE64, ""), b"");
    let xml = enveloping(&empty, "<ds:Object Id=\"o\"></ds:Object>");
    assert_eq!(plain_findings(&xml), []);
}

#[test]
fn a_reference_typed_as_an_object_or_a_manifest_only_reaches_this_signature() {
    let inside = "<ds:Object Id=\"o\"><b Id=\"b1\">Hello</b></ds:Object>";
    let inherited = format!("<b xmlns:ds=\"{DSIG}\" Id=\"b1\">Hello</b>");
    for kind in ["Object", "Manifest"] {
        let typed = |uri: &str| format!("Type=\"{DSIG}{kind}\" URI=\"{uri}\"");
        let own = reference(&typed("#b1"), "", inherited.as_bytes());
        assert_eq!(plain_findings(&enveloping(&own, inside)), []);
        let foreign = beside(&reference(&typed("#a1"), "", A));
        assert_eq!(plain_findings(&foreign), [missing("#a1")], "{kind}");
    }
}

/// The findings of a signature over a document outside it, given or not.
fn outside(kind: &str, transforms: &str, given: Option<&[u8]>) -> Vec<FindingKind> {
    let xml = signature(&reference(&format!("{kind}URI=\"a.xml\""), transforms, A), "");
    let mut context = Context::new(NOW);
    if let Some(given) = given {
        context = context.detached_content(given);
    }
    let mut found = kinds(&report(&xml, &context));
    let lacked = [
        FindingKind::NoSigningCertificateReference,
        FindingKind::NoClaimedSigningTime,
    ];
    found.retain(|kind| !lacked.contains(kind));
    found
}

#[test]
fn a_document_outside_that_cannot_be_evaluated_is_not_called_altered_or_missing() {
    let exclusive = transform(EXCLUSIVE, "");
    let xslt = transform(XSLT, "");
    assert_eq!(outside("", &xslt, None), [missing("a.xml")]);
    for (transforms, content, expected) in [
        (&exclusive, A, vec![]),
        (&xslt, A, vec![unsupported(XSLT)]),
        (&transform(ENVELOPED, ""), A, vec![unsupported(ENVELOPED)]),
        (&exclusive, b"<!DOCTYPE a><a/>", vec![unsupported(EXCLUSIVE)]),
        (&exclusive, b"<a>", vec![altered("a.xml")]),
    ] {
        assert_eq!(outside("", transforms, Some(content)), expected);
    }
}

#[test]
fn a_document_outside_is_never_an_object_of_the_signature() {
    let kind = format!("Type=\"{DSIG}Object\" ");
    assert_eq!(outside(&kind, "", Some(A)), [missing("a.xml")]);
}

#[test]
fn a_countersignature_whose_transforms_leave_nothing_of_the_value_covers_no_content() {
    let all = xpath("not(ancestor-or-self::ds:Signature)");
    let countersignature = signature(&reference("URI=\"#v\"", &all, b""), "");
    let properties = format!(
        "<ds:Object><x:QualifyingProperties xmlns:x=\"http://uri.etsi.org/01903/v1.3.2#\">\
         <x:UnsignedProperties><x:UnsignedSignatureProperties><x:CounterSignature>\
         {countersignature}</x:CounterSignature></x:UnsignedSignatureProperties>\
         </x:UnsignedProperties></x:QualifyingProperties></ds:Object>"
    );
    let parent = signature(&reference("URI=\"#a1\"", "", A), &properties);
    let parent = parent.replacen("<ds:SignatureValue>", "<ds:SignatureValue Id=\"v\">", 1);
    let xml = format!("<doc><a Id=\"a1\">Hello</a>{parent}</doc>");
    let report = report(&xml, &Context::new(NOW));
    assert!(!kinds(&report).contains(&NO_CONTENT));
    let [countersignature] = report.countersignatures() else {
        panic!("one countersignature expected")
    };
    assert!(kinds(countersignature).contains(&NO_CONTENT));
}
