//! Signing and augmenting a PDF over changes that are not allowed.

use crate::common;
use crate::pades_validate_changes::{catalog_of, judged, unrecognized};
use crate::pades_validate_earlier::edited;

use common::pades::{pending, sign};
use common::pdf::{PdfBuilder, one_page};
use common::{FixedRng, assert_golden};
use rades::DigestAlgorithm::Sha256;
use rades::SignatureAlgorithm;
use rades::Error;
use rades::pades::{CertificationLevel, Change, Document, Options, PdfError};
use rades::validation::ChangeRule;

/// A PDF signed by rades, with this certification, and then an entry that rades does not know.
fn changed(certification: Option<CertificationLevel>) -> Vec<u8> {
    let options = Options::default().time_stamp_allowance(2048);
    let (options, perms) = match certification {
        Some(level) => (options.certify(level), "/Perms << /DocMDP 4 0 R >>"),
        None => (options, ""),
    };
    let signed = sign(&one_page("", &[]).build(), &options);
    let (number, catalog) = catalog_of("5 0 R", &format!("{perms} /Extra 1"));
    let pdf = PdfBuilder::after(signed).object(number, &catalog);
    pdf.table("/Root 1 0 R").build()
}

fn co_sign(pdf: &[u8]) -> Vec<u8> {
    sign(pdf, &Options::default().time_stamp_allowance(2048))
}

fn has_the_change(rule: ChangeRule) -> Vec<(usize, Change, ChangeRule)> {
    vec![(0, unrecognized("Extra"), rule)]
}

#[test]
fn a_change_that_is_not_allowed_does_not_stop_the_co_signature() {
    let approval = |level| (Some(level), ChangeRule::Certification(level));
    for (certification, rule) in [
        (None, ChangeRule::General),
        approval(CertificationLevel::FormFilling),
        approval(CertificationLevel::Annotations),
    ] {
        let pdf = changed(certification);
        let revisions = Document::open(&pdf).unwrap().revisions_after_signing();
        assert_eq!(revisions[0].changes().unwrap(), [unrecognized("Extra")]);

        let expected = [
            ("Signature1".to_owned(), has_the_change(rule)),
            ("Signature2".to_owned(), vec![]),
        ];
        assert_eq!(judged(&co_sign(&pdf)), expected);
    }
}

#[test]
fn what_forbids_signing_is_refused_over_a_change_that_is_not_allowed_too() {
    let refused = |pdf: &[u8], options: &Options| match pending(pdf, "signer-ecdsa", SignatureAlgorithm::Ecdsa(Sha256), options) {
        Err(Error::Pdf(error)) => error,
        other => panic!("a refusal expected, not {other:?}"),
    };
    let certified = changed(Some(CertificationLevel::NoChanges));
    let error = refused(&certified, &Options::default());
    assert_eq!(error, PdfError::CertifiedAgainstChanges);

    let locked = common::read("pades/lock-all.pdf");
    let extra = (1, "/Type /Catalog", "/Type /Catalog /Extra 1");
    let locked = edited(locked, &[extra]);
    let error = refused(&locked, &Options::default().field("Review"));
    assert_eq!(error, PdfError::FieldLocked("Review".into()));
}

#[test]
fn a_document_time_stamp_over_a_change_leaves_the_finding_on_what_came_before() {
    let pdf = changed(None);
    let pending = Document::open(&pdf)
        .unwrap()
        .document_time_stamp(Sha256, 2560, &mut FixedRng(0x91))
        .unwrap();
    let token = common::tsa::token("bt-doc-over-change", pending.request());
    let stamped = pending.complete(&token).unwrap();
    assert_golden("pades/not-allowed-then-time-stamped.pdf", &stamped);

    let expected = [
        ("Signature1".to_owned(), has_the_change(ChangeRule::General)),
        ("Signature2".to_owned(), vec![]),
    ];
    assert_eq!(judged(&stamped), expected);
}

#[test]
fn augmenting_over_a_change_leaves_the_finding_on_what_came_before() {
    let augmented = |pdf: &[u8], field: &str, name: &str| {
        common::tsa::stamp_pdf(pdf, field, Sha256, name)
    };
    let first = ("Signature1".to_owned(), has_the_change(ChangeRule::General));

    // The signature before the change keeps its finding once augmented.
    let before = augmented(&changed(None), "Signature1", "bt-pades-before-change");
    assert_eq!(judged(&before), std::slice::from_ref(&first));

    let after = augmented(&co_sign(&changed(None)), "Signature2", "bt-pades-over-change");
    assert_golden("pades/not-allowed-then-augmented.pdf", &after);
    assert_eq!(judged(&after), [first, ("Signature2".to_owned(), vec![])]);
}
