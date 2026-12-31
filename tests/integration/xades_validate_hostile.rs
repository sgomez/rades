//! XML signatures made to exhaust `xades::Document::validate`.

use crate::common;
use crate::xades_validate::{NOW, altered, reference as object};

use base64ct::{Base64, Encoding as _};
use common::plain_xmldsig::{DSIG, ENVELOPED, EXCLUSIVE, reference, report, signature, transform};
use common::token::Token;
use common::xades::{XADES_132, property};
use rades::validation::{Context, Finding, FindingKind, Indication, SignatureReport, SignedObject, SubIndication};
use rades::xades::Document;


fn found(xml: &str) -> Vec<FindingKind> {
    let report = report(xml, &Context::new(NOW));
    report.findings().iter().map(|finding| finding.kind().clone()).collect()
}

fn count(found: &[FindingKind], kind: &FindingKind) -> usize {
    found.iter().filter(|found| *found == kind).count()
}

fn not_evaluated(uri: &str) -> FindingKind {
    let object = object(uri);
    FindingKind::WorkLimitReached { object }
}

/// How many of `references`, all to `target` and with another digest, were evaluated and how many
/// left for the work they take.
fn evaluated_and_left(references: &str, target: &str) -> (usize, usize) {
    let found = found(&signature(references, target));
    (count(&found, &altered("#o")), count(&found, &not_evaluated("#o")))
}

const FILTER2: &str = "http://www.w3.org/2002/06/xmldsig-filter2";

/// `count` known steps of a Filter 2.0, each of which reads the whole document.
fn steps(count: usize) -> String {
    let step = format!(
        "<f:XPath xmlns:f=\"{FILTER2}\" Filter=\"subtract\">/descendant::ds:Signature</f:XPath>"
    );
    transform(FILTER2, &step.repeat(count))
}

/// A `ds:Object` that a reference can name, of a megabyte.
fn large() -> String {
    format!("<ds:Object Id=\"o\">{}</ds:Object>", "x".repeat(1 << 20))
}

#[test]
fn the_references_that_take_more_work_than_a_document_may_are_left_and_say_so() {
    let one = reference("URI=\"#o\"", &steps(50), b"other");
    let (evaluated, left) = evaluated_and_left(&one.repeat(20), &large());
    assert_eq!(evaluated + left, 20);
    assert!(evaluated >= 5 && left >= 5, "{evaluated} evaluated, {left} left");
    // What takes little is still evaluated after them.
    let small = "<ds:Object Id=\"small\"></ds:Object>";
    let references = [one.repeat(20), reference("URI=\"#small\"", "", b"other")].concat();
    let found = found(&signature(&references, &[&large(), small].concat()));
    assert_eq!(count(&found, &altered("#small")), 1);
}

#[test]
fn many_signatures_share_the_limit_of_their_document() {
    let one = signature(&reference("URI=\"#o\"", &steps(50), b"other"), "");
    let signatures = one.repeat(20);
    let xml = format!("<r xmlns:ds=\"{DSIG}\">{}{signatures}</r>", large());
    let report = Document::open(xml.as_bytes()).unwrap().validate(&Context::new(NOW));
    let left = report.signatures().iter().filter(|report| {
        let mut kinds = report.findings().iter().map(Finding::kind);
        kinds.any(|kind| *kind == not_evaluated("#o"))
    });
    let left = left.count();
    assert!((5..=15).contains(&left), "{left} left");
    let custom = Indication::Indeterminate(SubIndication::Custom);
    assert_eq!(report.signatures()[19].verdict().indication(), custom);
}

#[test]
fn a_canonicalization_is_not_slower_for_the_namespaces_in_scope() {
    let count = 20_000;
    let declarations: String = (0..count).flat_map(|i| [" xmlns:n".to_owned(), i.to_string(), "=\"urn:n\"".to_owned()]).collect();
    let target = format!(
        "<ds:Object Id=\"o\"><e{declarations}>{}</e></ds:Object>",
        "<e/>".repeat(count)
    );
    for method in [EXCLUSIVE, "http://www.w3.org/TR/2001/REC-xml-c14n-20010315"] {
        let one = reference("URI=\"#o\"", &transform(method, ""), b"other");
        assert_eq!(evaluated_and_left(&one, &target), (1, 0));
    }
}

#[test]
fn references_into_the_deepest_document_are_evaluated() {
    let depth = 98;
    let target = format!(
        "<ds:Object Id=\"o\">{}{}</ds:Object>",
        "<e>".repeat(depth),
        "</e>".repeat(depth)
    );
    let exclusive = transform(EXCLUSIVE, "");
    let filtered = [&exclusive[..], &transform(ENVELOPED, "")].concat();
    for transforms in ["", &exclusive, &filtered] {
        let one = reference("URI=\"#o\"", transforms, b"other");
        assert_eq!(evaluated_and_left(&one, &target), (1, 0));
    }
}

#[test]
fn a_signature_value_left_for_the_work_it_takes_says_so() {
    let namespace = format!("urn:{}", "n".repeat(1 << 24));
    let signatures = signature("", "").repeat(160);
    let xml = format!("<r xmlns:n=\"{namespace}\">{signatures}</r>");
    let report = Document::open(xml.as_bytes()).unwrap().validate(&Context::new(NOW));
    let object = SignedObject::SignedInfo;
    let left = FindingKind::WorkLimitReached { object };
    let is_left = |report: &SignatureReport| report.findings().iter().any(|f| *f.kind() == left);
    assert!(!is_left(&report.signatures()[0]));
    assert!(is_left(&report.signatures()[159]));
}

#[test]
fn many_signatures_that_leave_out_many_elements_end_in_the_root_alone() {
    let one = signature(&reference("URI=\"#a\"", "", b"<a Id=\"a\"></a>"), "");
    let xml = format!(
        "<doc><a Id=\"a\"/>{}{}</doc>",
        "<b/>".repeat(200_000),
        one.repeat(20)
    );
    let report = Document::open(xml.as_bytes()).unwrap().validate(&Context::new(NOW));
    let uncovered = |at: usize| report.signatures()[at].coverage().unwrap().uncovered_elements();
    assert_eq!(uncovered(0).len(), 200_000);
    let [root] = uncovered(19) else {
        panic!("one element expected")
    };
    assert_eq!(root.name(), "doc");
}

/// Year 2200, when the certificate of `signer-rsa` has expired.
const EXPIRED: u64 = 7_258_118_400;

/// The report of a signature whose content time stamp, over its first reference of `count`
/// transforms, includes it `count` times.
fn stamped_over_many(count: usize) -> SignatureReport {
    let base64 = transform("http://www.w3.org/2000/09/xmldsig#base64", "").repeat(count);
    let references = [
        reference("Id=\"r\" URI=\"#o\"", &base64, b""),
        reference("URI=\"#p\"", "", b"other"),
    ];
    let include = "<xades:Include URI=\"#r\" referencedData=\"true\"></xades:Include>";
    let token = Base64::encode_string(&Token::over(b"", EXPIRED).sign());
    let stamp = include.repeat(count) + &property("EncapsulatedTimeStamp", &token);
    let stamp = property("IndividualDataObjectsTimeStamp", &stamp);
    let properties = property("SignedDataObjectProperties", &stamp);
    let objects = format!(
        "<ds:Object Id=\"o\"></ds:Object><ds:Object>\
         <xades:QualifyingProperties xmlns:xades=\"{XADES_132}\" Target=\"#s\">\
         <xades:SignedProperties Id=\"p\">{properties}</xades:SignedProperties>\
         </xades:QualifyingProperties></ds:Object>"
    );
    report(&signature(&references.concat(), &objects), &Context::new(NOW))
}

#[test]
fn a_time_stamp_that_includes_a_reference_of_many_transforms_many_times_is_left_and_says_so() {
    let expired = FindingKind::ExpiredBeforeContentTimeStamp;
    let has_expired = |report: &SignatureReport| report.findings().iter().any(|f| *f.kind() == expired);
    assert!(has_expired(&stamped_over_many(1)));

    let report = stamped_over_many(2_000);
    let [stamp] = report.content_time_stamps() else {
        panic!("one content time stamp expected")
    };
    let mut kinds = stamp.findings().iter().map(Finding::kind);
    assert!(kinds.any(|kind| *kind == not_evaluated("#o")), "{stamp:?}");
    assert!(!has_expired(&report), "{report:?}");
}
