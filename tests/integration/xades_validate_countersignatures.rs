//! What `xades::Document::validate` finds of each countersignature, under the signature it
//! countersigns.

use crate::common;

use std::fmt::Write as _;
use std::time::Duration;

use common::countersign::{
    CANONICAL, SIGNING_TIME, countersign, countersign_with, enveloping, sign,
};
use rades::cades::SignerPath;
use rades::validation::{Context, FindingKind, SignatureReport, SignedObject};
use rades::xades::{CountersignatureForm, Document, EnvelopedForm, Options};

/// An hour after the countersignatures.
const NOW: Duration = Duration::from_secs(SIGNING_TIME + 7200);
const FORMS: [CountersignatureForm; 2] = [
    CountersignatureForm::Enveloped,
    CountersignatureForm::Detached,
];

fn open_form() -> Vec<u8> {
    sign(CANONICAL.as_bytes(), EnvelopedForm::Open)
}

fn reports(xml: &[u8]) -> Vec<SignatureReport> {
    let report = Document::open(xml).unwrap().validate(&Context::new(NOW));
    report.signatures().to_vec()
}

/// The findings of a signature alone, but the chain that is never found.
fn kinds(report: &SignatureReport) -> Vec<FindingKind> {
    report
        .findings()
        .iter()
        .map(|finding| finding.kind().clone())
        .filter(|kind| *kind != FindingKind::NoCertificateChainFound)
        .collect()
}

fn only(reports: &[SignatureReport]) -> &SignatureReport {
    let [report] = reports else {
        panic!("one signature expected, not {}", reports.len())
    };
    report
}

/// `xml` with its one `from` changed to `to`.
fn change(xml: &[u8], from: &str, to: &str) -> Vec<u8> {
    let text = std::str::from_utf8(xml).unwrap();
    assert_eq!(text.matches(from).count(), 1, "{from}");
    text.replace(from, to).into_bytes()
}

#[test]
fn enveloped_and_detached_countersignatures_are_judged_under_their_parent() {
    // An enveloping signature takes no detached one: its root is the signature.
    for (xml, form) in [
        (open_form(), FORMS[0]),
        (open_form(), FORMS[1]),
        (enveloping(), FORMS[0]),
    ] {
        let signed = countersign(&xml, form).unwrap();
        let reports = reports(&signed);
        let parent = only(&reports);
        assert_eq!(kinds(parent), [], "{form:?}");
        assert_eq!(kinds(only(parent.countersignatures())), [], "{form:?}");
    }
}

#[test]
fn countersignatures_of_countersignatures_are_judged_under_theirs() {
    for first in FORMS {
        for second in FORMS {
            let signed = countersign_with(
                &countersign(&open_form(), first).unwrap(),
                &[SignerPath::signer(0).countersignature(0)],
                second,
                &Options::default(),
            )
            .unwrap();
            let reports = reports(&signed);
            let child = only(only(&reports).countersignatures());
            assert_eq!(kinds(child), [], "{first:?}, {second:?}");
            assert_eq!(kinds(only(child.countersignatures())), [], "{first:?}, {second:?}");
        }
    }
}

#[test]
fn an_altered_countersignature_says_nothing_of_its_parent_nor_the_other_way_round() {
    for form in FORMS {
        let signed = countersign(&open_form(), form).unwrap();
        let reports_of = |from, to| reports(&change(&signed, from, to));

        let altered = reports_of("T13:00:00Z", "T13:00:01Z");
        assert_eq!(kinds(only(&altered)), [], "{form:?}");
        let child = kinds(only(only(&altered).countersignatures()));
        assert!(
            matches!(&child[..], [FindingKind::HashFailure { .. }]),
            "{form:?}: {child:?}"
        );

        let altered = reports_of("Hello, world", "Hello, W0rld");
        let parent = only(&altered);
        let object = SignedObject::Reference { uri: String::new() };
        assert_eq!(kinds(parent), [FindingKind::HashFailure { object }], "{form:?}");
        assert_eq!(kinds(only(parent.countersignatures())), [], "{form:?}");
    }
}

/// Two co-signatures, with the countersignature of the first moved into the second.
fn misplaced() -> Vec<u8> {
    let certificate = common::certificate("signer-ecdsa");
    let pending = Document::open(&open_form())
        .unwrap()
        .co_sign_enveloped(
            EnvelopedForm::Open,
            "text/xml",
            &certificate,
            common::countersign::ECDSA_SHA384,
            common::countersign::time(60),
            &Options::default(),
        )
        .unwrap();
    let value = common::sign_ecdsa("signer-ecdsa", &pending.data_to_sign()[0]);
    let both = pending.complete(&[value]).unwrap();
    let signed = countersign(&both, CountersignatureForm::Enveloped).unwrap();
    let mut text = String::from_utf8(signed).unwrap();
    let start = text.find("<xades:UnsignedProperties").unwrap();
    let end = "</xades:UnsignedProperties>";
    let end = text.find(end).unwrap() + end.len();
    let moved: String = text.drain(start..end).collect();
    let second = text.rfind("</xades:QualifyingProperties>").unwrap();
    text.insert_str(second, &moved);
    text.into_bytes()
}

#[test]
fn a_countersignature_that_does_not_reference_its_parents_value_is_a_hash_failure_of_it() {
    let reports = reports(&misplaced());
    let [first, second] = &reports[..] else {
        panic!("two co-signatures expected")
    };
    assert_eq!(kinds(first), []);
    assert_eq!(first.countersignatures(), []);
    assert_eq!(kinds(second), []);
    let object = SignedObject::CountersignedValue;
    assert_eq!(
        kinds(only(second.countersignatures())),
        [FindingKind::HashFailure { object }]
    );
}

/// A root signature and `levels` of detached countersignatures, each of the one before.
fn chain(levels: usize) -> Vec<u8> {
    let signatures = (0..=levels).fold(String::new(), |mut signatures, level| {
        let target = level.checked_sub(1).map_or_else(
            || String::from("content"),
            |parent| format!("value-{parent}"),
        );
        let _ = write!(
            signatures,
            "<ds:Signature><ds:SignedInfo><ds:Reference URI=\"#{target}\"/></ds:SignedInfo>\
             <ds:SignatureValue Id=\"value-{level}\">AAAA</ds:SignatureValue></ds:Signature>"
        );
        signatures
    });
    format!(
        "<doc xmlns:ds=\"{}\"><a Id=\"content\"/>{signatures}</doc>",
        common::countersign::DSIG
    )
    .into_bytes()
}

#[test]
fn the_deepest_nesting_the_reader_allows_is_validated() {
    // The reader nests 100 levels and lists the next one as a root.
    let reports = reports(&chain(101));
    let [first, beyond] = &reports[..] else {
        panic!("the chain and what is past it expected")
    };
    let depth = std::iter::successors(Some(first), |r| r.countersignatures().first()).count();
    assert_eq!(depth, 101);
    assert_eq!(beyond.countersignatures(), []);
}
