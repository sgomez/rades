//! How `Document::validate` judges the annotations added, modified or removed after a signature.

use crate::common;
use crate::pades_validate_changes::{Objects, judged, last, reference, signed};

use common::pades::sign;
use common::pdf::{PdfBuilder, one_page};
use rades::pades::{CertificationLevel, Change, Document, Options};
use rades::validation::ChangeRule;

const HIGHLIGHT: &str = "<< /Type /Annot /Subtype /Highlight /Rect [10 10 50 50] /F 4 >>";

fn page(annotations: &str) -> (u32, String) {
    let page = "/Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Resources << >>";
    (3, format!("<< {page} /Annots [{annotations}] >>"))
}

fn highlight(entries: &str) -> (u32, String) {
    (7, HIGHLIGHT.replace("/F 4", entries))
}

#[test]
fn an_annotation_is_allowed_from_p_3_on_and_without_a_certification() {
    use CertificationLevel::{Annotations, FormFilling, NoChanges};
    let certified = |p: u8, level| {
        let entries = reference(&format!("/P {p}"));
        (entries, p, ChangeRule::Certification(level))
    };
    let columns = [
        certified(1, NoChanges),
        certified(2, FormFilling),
        certified(3, Annotations),
        (String::new(), 3, ChangeRule::General),
    ];
    let add: Objects = vec![highlight("/F 4"), page("7 0 R")];
    let cases = [
        (vec![add.clone()], Change::AnnotationAdded { page: 1 }),
        (
            vec![add.clone(), vec![highlight("/F 2")]],
            Change::AnnotationModified { page: 1 },
        ),
        (
            vec![add, vec![page("")]],
            Change::AnnotationRemoved { page: 1 },
        ),
    ];
    for (revisions, expected) in cases {
        for (entries, permission, rule) in &columns {
            let (changes, found) = last(signed(entries), &revisions);
            assert_eq!(changes, std::slice::from_ref(&expected));
            let broken = (*permission < 3).then(|| (expected.clone(), *rule));
            assert_eq!(found, Vec::from_iter(broken), "{entries}");
        }
    }
}

#[test]
fn a_structure_tree_that_comes_with_an_annotation_is_judged_as_it() {
    let tagged = "/Type /Catalog /Pages 2 0 R /AcroForm 6 0 R /StructTreeRoot << /K [] >>";
    let add = vec![(1, format!("<< {tagged} >>")), highlight("/F 4"), page("7 0 R")];
    let (changes, found) = last(signed(&reference("/P 3")), &[add]);
    let added = Change::AnnotationAdded { page: 1 };
    assert_eq!(changes, [added, Change::StructureTree]);
    assert_eq!(found, []);
}

#[test]
fn the_copies_of_a_stamp_are_annotations_added_that_p_3_allows() {
    let pdf = common::read("pades-copies/certified-3-then-copies.pdf");
    let revisions = Document::open(&pdf).unwrap().revisions_after_signing();
    let changes = revisions[0].changes().unwrap();
    let copies = changes.iter().filter_map(|change| match change {
        Change::AnnotationAdded { page } => Some(*page),
        _ => None,
    });
    assert!(copies.count() > 0, "{changes:?}");
    assert!(judged(&pdf).iter().all(|(_, found)| found.is_empty()));
}

/// The page of a PDF that rades signed, with these annotations.
fn annotated(annotations: &str, objects: &[(u32, String)], pdf: Vec<u8>) -> Vec<u8> {
    let pdf = PdfBuilder::after(pdf).object(3, &page(annotations).1);
    let put = |pdf: PdfBuilder, (number, body): &(u32, String)| pdf.object(*number, body);
    objects.iter().fold(pdf, put).table("/Root 1 0 R").build()
}

fn golden(name: &str, pdf: &[u8]) {
    common::assert_golden(&format!("pades/not-allowed-certified-2-{name}.pdf"), pdf);
}

#[test]
fn only_the_certification_has_the_finding_of_an_annotation_after_an_approval() {
    let level = CertificationLevel::FormFilling;
    let certified = sign(&one_page("", &[]).build(), &Options::default().certify(level));
    let approved = sign(&certified, &Options::default());
    // The widgets of the two signatures are 5 and 7.
    let pdf = annotated("5 0 R 7 0 R 20 0 R", &[(20, HIGHLIGHT.to_owned())], approved);
    golden("annotation-added", &pdf);
    let rule = ChangeRule::Certification(level);
    let finding = (1, Change::AnnotationAdded { page: 1 }, rule);
    let expected = [
        ("Signature1".to_owned(), vec![finding]),
        ("Signature2".to_owned(), vec![]),
    ];
    assert_eq!(judged(&pdf), expected);
}

#[test]
fn an_annotation_modified_or_removed_after_a_certification_matches_its_golden_vectors() {
    let level = CertificationLevel::FormFilling;
    let original = one_page("", &[(4, HIGHLIGHT)]).object(3, &page("4 0 R").1);
    let original = original.table("/Root 1 0 R").build();
    let certified = sign(&original, &Options::default().certify(level));
    // The widget of the signature is 6.
    let hidden = (4, HIGHLIGHT.replace("/F 4", "/F 2"));
    let modified = annotated("4 0 R 6 0 R", &[hidden], certified.clone());
    let removed = annotated("6 0 R", &[], certified);
    for (name, pdf, change) in [
        (
            "annotation-modified",
            modified,
            Change::AnnotationModified { page: 1 },
        ),
        (
            "annotation-removed",
            removed,
            Change::AnnotationRemoved { page: 1 },
        ),
    ] {
        golden(name, &pdf);
        let finding = (0, change, ChangeRule::Certification(level));
        assert_eq!(judged(&pdf), [("Signature1".to_owned(), vec![finding])]);
    }
}
