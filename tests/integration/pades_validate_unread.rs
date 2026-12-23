//! What `Document::validate` finds of the revisions that cannot be analysed.

use crate::cades_validate::NOW;
use crate::common;
use crate::pades_revisions::{ROOT, update};
use crate::pades_validate_changes::{catalog_of, reference, signed, unrecognized};

use common::pades::{last as find_last, sign};
use common::pdf::{PdfBuilder, one_page};
use rades::pades::{CertificationLevel, Change, Document, Options, PdfError};
use rades::validation::{ChangeRule, Context, FindingKind};

const DAMAGED: &str = "<< /Type /Page /Broken";
const PAGE: &str =
    "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Resources << >> /Annots [5 0 R] >>";
const NOT_CLOSED: fn(&PdfError) -> bool = |error| matches!(error, PdfError::Syntax { .. });

/// The findings about later revisions of each signature and then of each document time stamp.
pub fn about_revisions(pdf: &[u8]) -> Vec<(String, Vec<FindingKind>)> {
    let report = Document::open(pdf).unwrap().validate(&Context::new(NOW));
    let signatures = report.signatures().iter();
    let signatures = signatures.map(|(name, node)| (name.clone(), node.findings().to_vec()));
    let stamps = report.document_time_stamps().iter();
    let stamps = stamps.map(|(name, stamp)| (name.clone(), stamp.findings().to_vec()));
    let about = |kind: &FindingKind| {
        matches!(
            kind,
            FindingKind::ChangeNotAllowed { .. } | FindingKind::RevisionNotAnalysed { .. }
        )
    };
    let nodes = signatures.chain(stamps).map(|(name, findings)| {
        let kinds = findings.iter().map(|finding| finding.kind().clone());
        (name, kinds.filter(about).collect())
    });
    nodes.collect()
}

fn unread(revision: usize) -> FindingKind {
    FindingKind::RevisionNotAnalysed { revision }
}

fn general(revision: usize, path: &str) -> FindingKind {
    FindingKind::ChangeNotAllowed {
        revision,
        change: unrecognized(path),
        rule: ChangeRule::General,
    }
}

/// A PDF that rades signed, whose field is 5, with these bodies of its page, one per revision.
fn paged(pages: &[&str]) -> PdfBuilder {
    let pdf = PdfBuilder::after(sign(&one_page("", &[]).build(), &Options::default()));
    pages.iter().fold(pdf, |pdf, page| update(pdf, &[(3, page)]))
}

/// `pdf` with its page as it was and another entry in its catalog.
fn restored(pdf: PdfBuilder) -> Vec<u8> {
    update(pdf, &[(3, PAGE), (1, &catalog_of("5 0 R", "/Extra 1").1)]).build()
}

/// What each revision after the first signature changed or, of a damaged one, `None`.
fn listed(pdf: &[u8], why: fn(&PdfError) -> bool) -> Vec<Option<Vec<Change>>> {
    let revisions = Document::open(pdf).unwrap().revisions_after_signing();
    let one = |revision: &rades::pades::Revision| match revision.changes() {
        Ok(changes) => Some(changes.to_vec()),
        Err(error) => {
            assert!(why(error), "{error:?}");
            None
        }
    };
    revisions.iter().map(one).collect()
}

fn golden(name: &str, pdf: &[u8]) {
    common::assert_golden(&format!("pades/not-analysed-{name}.pdf"), pdf);
}

#[test]
fn a_damaged_revision_in_the_middle_hides_neither_itself_nor_the_next() {
    let changed = restored(paged(&[DAMAGED]));
    golden("middle", &changed);
    let extra = vec![unrecognized("Extra")];
    assert_eq!(listed(&changed, NOT_CLOSED), [None, Some(extra)]);
    let expected = vec![unread(0), general(1, "Extra")];
    assert_eq!(about_revisions(&changed), [("Signature1".to_owned(), expected)]);

    let same = paged(&[DAMAGED, PAGE]).build();
    assert_eq!(listed(&same, NOT_CLOSED), [None, Some(vec![])]);
    assert_eq!(about_revisions(&same)[0].1, [unread(0)]);
}

#[test]
fn a_damaged_revision_at_the_end_is_a_finding_without_a_sub_indication() {
    let pdf = paged(&[DAMAGED]).build();
    golden("end", &pdf);
    assert_eq!(listed(&pdf, NOT_CLOSED), [None]);
    assert_eq!(about_revisions(&pdf)[0].1, [unread(0)]);
    assert_eq!(unread(0).sub_indication(), None);
}

#[test]
fn two_damaged_revisions_in_a_row_are_both_skipped() {
    let pdf = restored(paged(&[DAMAGED, DAMAGED]));
    golden("two", &pdf);
    let extra = vec![unrecognized("Extra")];
    assert_eq!(listed(&pdf, NOT_CLOSED), [None, None, Some(extra)]);
    let expected = [unread(0), unread(1), general(2, "Extra")];
    assert_eq!(about_revisions(&pdf)[0].1, expected);
}

#[test]
fn only_what_came_before_a_damaged_revision_has_its_finding() {
    let damaged = paged(&[DAMAGED, PAGE]).build();
    let pdf = sign(&damaged, &Options::default());
    let expected = [
        ("Signature1".to_owned(), vec![unread(0)]),
        ("Signature2".to_owned(), vec![]),
    ];
    assert_eq!(about_revisions(&pdf), expected);

    // The time stamp is before it too.
    let stamped = PdfBuilder::after(common::read("pades/bt-doc-rsa.pdf"));
    let found = about_revisions(&update(stamped, &[(3, DAMAGED)]).build());
    assert_eq!(found.len(), 2);
    for (name, kinds) in found {
        assert_eq!(kinds.last(), Some(&unread(1)), "{name}");
    }
}

/// `pdf` after a change to its last catalog that leaves the revision unreadable, and then after
/// another revision with the original one and `more`.
fn catalog_damaged_and_restored(mut pdf: Vec<u8>, more: &str) -> Vec<u8> {
    let at = find_last(&pdf, b"1 0 obj\n") + 8;
    let end = at + pdf[at..].windows(6).position(|w| w == b"endobj").unwrap();
    let catalog = String::from_utf8(pdf[at..end].to_vec()).unwrap();
    let damaged = catalog.replace("/Catalog", "/Xatalog");
    pdf.splice(at..end, damaged.bytes());
    let catalog = catalog.trim_end().strip_suffix(">>").unwrap();
    let restored = format!("{catalog} {more} >>");
    update(PdfBuilder::after(pdf), &[(1, &restored)]).build()
}

#[test]
fn a_signature_in_a_damaged_revision_is_told_that_what_came_after_it_is_not_known() {
    let once = sign(&one_page("", &[]).build(), &Options::default());
    let twice = sign(&once, &Options::default());
    let pdf = catalog_damaged_and_restored(twice, "/Extra 1");
    let expected = [
        ("Signature1".to_owned(), vec![unread(0), general(1, "Extra")]),
        ("Signature2".to_owned(), vec![unread(0)]),
    ];
    assert_eq!(about_revisions(&pdf), expected);
    // Nothing came after it.
    let extra = |pdf: Vec<u8>, body: &str| {
        let pdf = PdfBuilder::after(pdf);
        let catalog = "<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [5 0 R] /SigFlags 3 >> /Extra 90 0 R >>";
        update(pdf, &[(1, catalog), (90, body)]).build()
    };
    let last = sign(&extra(once.clone(), DAMAGED), &Options::default());
    let expected = [
        ("Signature1".to_owned(), vec![unread(0), unread(1)]),
        ("Signature2".to_owned(), vec![]),
    ];
    assert_eq!(about_revisions(&last), expected);
    // Its form could be read, but the rest not.
    let later = update(PdfBuilder::after(last), &[(90, "1")]).build();
    assert_eq!(about_revisions(&later)[1].1, [unread(1)]);
}

#[test]
fn the_revision_of_the_first_signature_may_be_the_damaged_one() {
    let once = sign(&one_page("", &[]).build(), &Options::default());
    let pdf = catalog_damaged_and_restored(once, "");
    assert_eq!(listed(&pdf, |e| *e == PdfError::InvalidEntry("/Root")), [None]);
    assert_eq!(about_revisions(&pdf)[0].1, [unread(0)]);
    // From there on it is as with any other.
    let later = restored(PdfBuilder::after(pdf));
    assert_eq!(about_revisions(&later)[0].1, [unread(0), general(1, "Extra")]);
    // So it is if its form can be read but the rest not.
    let pdf = one_page("/Extra 90 0 R", &[(90, DAMAGED)]).build();
    let signed = PdfBuilder::after(sign(&pdf, &Options::default()));
    let pdf = update(update(signed, &[(90, "1")]), &[(90, "2")]).build();
    assert_eq!(about_revisions(&pdf)[0].1, [unread(0), general(1, "Extra")]);
}

#[test]
fn a_damaged_revision_before_the_first_signature_is_not_listed() {
    let signed = sign(&one_page("", &[]).build(), &Options::default());
    let text: String = signed.iter().map(|b| char::from(*b)).collect();
    let mut pdf = signed.clone();
    let catalog = text.find("/Catalog").unwrap();
    pdf[catalog + 1] = b'X';
    assert_eq!(listed(&pdf, |_| true), []);
    assert_eq!(about_revisions(&pdf)[0].1, []);
}

#[test]
fn bytes_after_the_last_revision_that_form_none_are_not_analysed() {
    let pdf = signed("");
    let section = pdf.section();
    let whole = |pdf: PdfBuilder, tail: &str| pdf.raw(tail).build();
    let end = format!("startxref\n{section}\n%%EOF\n");
    let no_revision: fn(&PdfError) -> bool = |error| *error == PdfError::NoRevision;
    for tail in [
        format!("90 0 obj\n(hidden)\nendobj\n{end}"),
        format!("xyz\n{end}"),
        end.clone(),
    ] {
        let pdf = whole(pdf.clone(), &tail);
        assert_eq!(listed(&pdf, no_revision), [None], "{tail}");
        assert_eq!(about_revisions(&pdf)[0].1, [unread(0)], "{tail}");
    }
    // They may take a revision back.
    let later = update(pdf.clone(), &[(3, "<< /Type /Page /Rotate 90 >>")]);
    let back = whole(later, &end);
    assert_eq!(about_revisions(&back)[0].1, [unread(0)]);

    for blanks in ["", "\n", "\r\n \t\n\0\x0c"] {
        let pdf = whole(pdf.clone(), blanks);
        assert_eq!(listed(&pdf, no_revision), []);
        assert_eq!(about_revisions(&pdf)[0].1, []);
    }
    // A save that changes nothing is a revision.
    let saved = pdf.table(ROOT).build();
    assert_eq!(listed(&saved, no_revision), [Some(vec![])]);
    assert_eq!(about_revisions(&saved)[0].1, []);
    // Also with nothing between it and the one before.
    let mut close = signed("").build();
    close.truncate(close.trim_ascii_end().len());
    let saved = PdfBuilder::after(close).table(ROOT).build();
    assert_eq!(listed(&saved, no_revision), [Some(vec![])]);

    let signed = sign(&one_page("", &[]).build(), &Options::default());
    let section = PdfBuilder::after(signed.clone()).section();
    let tail = format!("90 0 obj\n(hidden)\nendobj\nstartxref\n{section}\n%%EOF\n");
    golden("trailing-bytes", &[&signed[..], tail.as_bytes()].concat());
}

#[test]
fn a_signature_altered_after_a_damaged_revision_is_judged_by_what_it_was() {
    let certified = signed(&reference("/P 1"));
    let bytes = certified.clone().build();
    let text: String = bytes.iter().map(|b| char::from(*b)).collect();
    let dictionary = text.split_once("\n5 0 obj\n").unwrap().1;
    let dictionary = dictionary.split_once("\nendobj").unwrap().0;
    // With other /Contents, only its field tells which one it was.
    let looser = dictionary.replace("/P 1", "/P 3").replace("00>", "01>");
    let pdf = update(certified, &[(6, "<< /Fields 1 >>")]);
    let form = "<< /Fields [4 0 R] /SigFlags 3 >>";
    let pdf = update(pdf, &[(6, form), (5, &looser)]).build();
    let not_allowed = |change| FindingKind::ChangeNotAllowed {
        revision: 1,
        change,
        rule: ChangeRule::Certification(CertificationLevel::NoChanges),
    };
    let field = || "Foreign".to_owned();
    let expected = [
        unread(0),
        not_allowed(Change::SignatureAltered { field: field() }),
        not_allowed(Change::CertificationAltered { field: field() }),
    ];
    assert_eq!(about_revisions(&pdf)[0].1, expected);
}

#[test]
fn a_lock_is_judged_after_a_damaged_revision_too() {
    let lock = "/Reference [<< /TransformMethod /FieldMDP /TransformParams << /Action /All >> >>]";
    let pdf = update(signed(lock), &[(3, DAMAGED)]);
    let page = "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Resources << >> >>";
    let form = "<< /Fields [4 0 R 7 0 R] /SigFlags 3 >>";
    let text = "<< /FT /Tx /T (Text) >>";
    let pdf = update(pdf, &[(3, page), (6, form), (7, text)]).build();
    let added = FindingKind::ChangeNotAllowed {
        revision: 1,
        change: Change::FieldAdded {
            field: "Text".to_owned(),
        },
        rule: ChangeRule::Lock,
    };
    assert_eq!(about_revisions(&pdf)[0].1, [unread(0), added]);
}
