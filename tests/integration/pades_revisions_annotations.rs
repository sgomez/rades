//! The annotations that each revision after the first signature added, modified or removed.

use crate::common;
use crate::pades_revisions::{SIGNATURE, last, signed_with, update};

use common::pdf::{PdfBuilder, one_page};
use rades::pades::{Change, Document};

const HIGHLIGHT: &str = "<< /Type /Annot /Subtype /Highlight /Rect [10 10 50 50] /F 4 >>";

fn page(annotations: &str) -> String {
    let page = "/Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Resources << >>";
    format!("<< {page} /Annots {annotations} >>")
}

/// A signed PDF whose page has these annotations among the objects.
fn annotated(annotations: &str, objects: &[(u32, &str)]) -> PdfBuilder {
    update(signed_with(objects), &[(3, &page(annotations))])
}

/// A PDF signed with these annotations already in its page.
fn signed_annotated(annotations: &str, objects: &[(u32, &str)]) -> PdfBuilder {
    let page = page(annotations);
    let form = [
        (4, "<< /FT /Sig /T (Approval) /V 5 0 R >>"),
        (5, SIGNATURE),
        (6, "<< /Fields [4 0 R] >>"),
    ];
    let pdf = one_page("/AcroForm 6 0 R", &[&form[..], objects].concat());
    pdf.object(3, &page).table(crate::pades_revisions::ROOT)
}

fn added(page: usize) -> Change {
    Change::AnnotationAdded { page }
}

fn modified(page: usize) -> Change {
    Change::AnnotationModified { page }
}

fn removed(page: usize) -> Change {
    Change::AnnotationRemoved { page }
}

#[test]
fn an_annotation_added_is_one_change_with_its_page() {
    let pdf = update(signed_with(&[]), &[(7, HIGHLIGHT), (3, &page("[7 0 R]"))]);
    assert_eq!(last(pdf), [added(1)]);
    let direct = update(signed_with(&[]), &[(3, &page(&format!("[{HIGHLIGHT}]")))]);
    assert_eq!(last(direct), [added(1)]);
}

#[test]
fn an_annotation_removed_is_one_change() {
    let pdf = signed_annotated("[7 0 R]", &[(7, HIGHLIGHT)]);
    assert_eq!(last(update(pdf.clone(), &[(3, &page("[]"))])), [removed(1)]);
    let gone = "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Resources << >> >>";
    assert_eq!(last(update(pdf, &[(3, gone)])), [removed(1)]);
}

#[test]
fn another_annotation_in_the_place_of_one_is_not_it_modified() {
    let note = "<< /Type /Annot /Subtype /Text /Rect [0 0 1 1] /NM (note) >>";
    let other = note.replace("(note)", "(other)");
    let pdf = signed_annotated("[7 0 R]", &[(7, note)]);
    for another in [HIGHLIGHT, &other] {
        let pdf = update(pdf.clone(), &[(8, another), (3, &page("[8 0 R]"))]);
        assert_eq!(last(pdf), [added(1), removed(1)]);
    }
}

#[test]
fn a_change_to_an_annotation_its_flags_or_its_appearance_alone_is_one_change() {
    let form = "<< /Type /XObject /Subtype /Form /BBox [0 0 1 1] /Length 3 >>\nstream\n1 g\nendstream";
    let other = "<< /Type /XObject /Subtype /Form /BBox [0 0 1 1] /Length 3 >>\nstream\n0 g\nendstream";
    let shown = HIGHLIGHT.replace("/F 4", "/F 4 /AP << /N 8 0 R >>");
    let pdf = signed_annotated("[7 0 R]", &[(7, &shown), (8, form)]);
    let hidden = shown.replace("/F 4", "/F 2");
    assert_eq!(last(update(pdf.clone(), &[(7, &hidden)])), [modified(1)]);
    assert_eq!(last(update(pdf.clone(), &[(8, other)])), [modified(1)]);
    // Under another number.
    let pdf = update(pdf, &[(9, &hidden), (3, &page("[9 0 R]"))]);
    assert_eq!(last(pdf), [modified(1)]);
}

#[test]
fn the_same_annotations_in_another_array_are_no_change() {
    let other = "<< /Type /Annot /Subtype /Text /Rect [0 0 1 1] /NM (note) /P 3 0 R >>";
    let pdf = signed_annotated("[7 0 R 8 0 R]", &[(7, HIGHLIGHT), (8, other)]);
    for pdf in [
        update(pdf.clone(), &[(3, &page("[8 0 R 7 0 R]"))]),
        update(pdf.clone(), &[(9, "[7 0 R 8 0 R]"), (3, &page("9 0 R"))]),
        update(pdf.clone(), &[(9, HIGHLIGHT), (10, other), (3, &page("[9 0 R 10 0 R]"))]),
        update(pdf, &[(3, &page(&format!("[{HIGHLIGHT} 8 0 R]")))]),
    ] {
        assert_eq!(last(pdf), []);
    }
}

#[test]
fn a_popup_and_its_parent_change_apart() {
    let note = "<< /Type /Annot /Subtype /Text /Rect [0 0 1 1] /P 3 0 R /Popup 8 0 R >>";
    let popup = "<< /Type /Annot /Subtype /Popup /Rect [2 2 3 3] /P 3 0 R /Parent 7 0 R >>";
    let pdf = signed_annotated("[7 0 R 8 0 R]", &[(7, note), (8, popup)]);
    let open = popup.replace("/Parent", "/Open true /Parent");
    assert_eq!(last(update(pdf, &[(8, &open)])), [modified(1)]);
}

#[test]
fn a_link_to_a_page_does_not_change_with_that_page() {
    let link = "<< /Type /Annot /Subtype /Link /Rect [0 0 1 1] /Dest [3 0 R /Fit] >>";
    let pdf = signed_annotated("[7 0 R]", &[(7, link)]);
    let taller = page("[7 0 R]").replace("200 200", "200 300");
    let changes = last(update(pdf, &[(3, &taller)]));
    assert_eq!(changes, [Change::PageAltered { page: 1 }]);
}

#[test]
fn a_widget_of_a_field_is_not_an_annotation() {
    let field = "<< /Type /Annot /Subtype /Widget /FT /Sig /T (Other) /Rect [0 0 0 0] >>";
    let catalog = "<< /Fields [4 0 R 7 0 R] >>";
    let pdf = update(signed_with(&[]), &[(6, catalog), (7, field), (3, &page("[7 0 R]"))]);
    let name = "Other".to_owned();
    assert_eq!(last(pdf), [Change::SignatureFieldAdded { field: name }]);
}

#[test]
fn a_widget_that_leaves_its_page_is_not_silent() {
    let field = "<< /Type /Annot /Subtype /Widget /FT /Sig /T (Approval) /V 5 0 R /Rect [0 0 0 0] >>";
    let pdf = signed_annotated("[4 0 R]", &[]);
    let pdf = update(pdf, &[(4, field), (3, &page("[4 0 R]"))]);
    let pdf = update(pdf, &[(3, &page("[]"))]);
    let field = "Approval".to_owned();
    assert_eq!(last(pdf), [Change::SignatureAltered { field }]);
}

#[test]
fn an_annotation_undone_is_reported_twice() {
    let pdf = annotated("[7 0 R]", &[(7, HIGHLIGHT)]);
    let pdf = update(pdf, &[(3, &page("[]"))]).build();
    let revisions = Document::open(&pdf).unwrap().revisions_after_signing();
    let changes: Vec<_> = revisions.iter().map(|r| r.changes().unwrap().to_vec()).collect();
    assert_eq!(changes, [vec![added(1)], vec![removed(1)]]);
}

#[test]
fn the_number_of_the_page_is_given_from_1() {
    let second = "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Resources << >> >>";
    let tree = "<< /Type /Pages /Kids [3 0 R 8 0 R] /Count 2 >>";
    let pdf = signed_annotated("[]", &[(2, tree), (8, second)]);
    let noted = second.replace(">> >>", ">> /Annots [7 0 R] >>");
    assert_eq!(last(update(pdf, &[(7, HIGHLIGHT), (8, &noted)])), [added(2)]);
}
