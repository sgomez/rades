//! The scripts, actions, attachments, optional content and output intents that a revision changes.

use crate::common;
use crate::pades_revisions::{SIGNATURE, last, signed_with, update};

use common::pdf::{PdfBuilder, one_page};
use rades::pades::{Change, Document, Edit, PdfError};

const JS: &str = "<< /S /JavaScript /JS (app.alert\\(1\\)) >>";
const OTHER_JS: &str = "<< /S /JavaScript /JS (app.alert\\(2\\)) >>";
const URI: &str = "<< /S /URI /URI (https://example.org) >>";
const HIGHLIGHT: &str = "/Type /Annot /Subtype /Highlight /Rect [10 10 50 50]";
const FILE: &str = "<< /Type /Filespec /F (a.txt) >>";
const OTHER_FILE: &str = "<< /Type /Filespec /F (b.txt) >>";

fn catalog(more: &str) -> String {
    format!("<< /Type /Catalog /Pages 2 0 R /AcroForm 6 0 R {more} >>")
}

fn page(more: &str) -> String {
    let page = "/Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Resources << >>";
    format!("<< {page} {more} >>")
}

/// The changes when object `number` of a signed PDF goes from one body to another.
fn between(number: u32, before: &str, after: &str) -> Vec<Change> {
    let form = [
        (4, "<< /FT /Sig /T (Approval) /V 5 0 R >>"),
        (5, SIGNATURE),
        (6, "<< /Fields [4 0 R] >>"),
    ];
    let pdf = one_page("/AcroForm 6 0 R", &form);
    let pdf = pdf.object(number, before).table(crate::pades_revisions::ROOT);
    last(update(pdf, &[(number, after)]))
}

/// Adds, modifies and removes what `entry` of object `number` holds.
fn each_edit(
    number: u32,
    object: impl Fn(&str) -> String,
    (entry, one, other): (&str, &str, &str),
    change: fn(Edit) -> Change,
) {
    let with = |value| object(&format!("{entry} {value}"));
    let (none, one, other) = (object(""), with(one), with(other));
    for (before, after, edit) in [
        (&none, &one, Edit::Added),
        (&one, &other, Edit::Modified),
        (&one, &none, Edit::Removed),
    ] {
        assert_eq!(between(number, before, after), [change(edit)], "{after}");
    }
}

#[test]
fn an_open_action_and_an_aa_are_automatic_actions() {
    let destination = ("/OpenAction", "[3 0 R /Fit]", "[3 0 R /XYZ 0 0 1]");
    each_edit(1, catalog, destination, Change::AutomaticAction);
    let will_close = (format!("<< /WC {URI} >>"), format!("<< /WS {URI} >>"));
    let of_document = ("/AA", &*will_close.0, &*will_close.1);
    each_edit(1, catalog, of_document, Change::AutomaticAction);
    let of_page = ("/AA", &*will_close.0, &*will_close.1);
    each_edit(3, page, of_page, Change::AutomaticAction);
}

#[test]
fn scripts_are_those_of_the_names_and_of_an_action() {
    let tree = |script| format!("<< /JavaScript << /Names [(a) {script}] >> >>");
    let names = ("/Names", &*tree(JS), &*tree(OTHER_JS));
    each_edit(1, catalog, names, Change::Script);
    // A second script in the tree is one added.
    let one = catalog(&format!("/Names {}", tree(JS)));
    let two = catalog(&format!("/Names << /JavaScript << /Names [(a) {JS} (b) {OTHER_JS}] >> >>"));
    assert_eq!(between(1, &one, &two), [Change::Script(Edit::Added)]);
    assert_eq!(between(1, &two, &one), [Change::Script(Edit::Removed)]);
    // Split among kids, they are the same.
    let kids = format!("/Names << /JavaScript << /Kids [<< /Limits [(a) (a)] /Names [(a) {JS}] >>] >> >>");
    assert_eq!(between(1, &one, &catalog(&kids)), []);
}

#[test]
fn an_embedded_or_associated_file_is_an_attachment() {
    let tree = |file| format!("<< /EmbeddedFiles << /Names [(a) {file}] >> >>");
    let names = ("/Names", &*tree(FILE), &*tree(OTHER_FILE));
    each_edit(1, catalog, names, Change::Attachment);
    let associated = (&*format!("[{FILE}]"), &*format!("[{OTHER_FILE}]"));
    each_edit(1, catalog, ("/AF", associated.0, associated.1), Change::Attachment);
    each_edit(3, page, ("/AF", associated.0, associated.1), Change::Attachment);
}

#[test]
fn optional_content_and_output_intents_are_told_apart() {
    let content = ("/OCProperties", "<< /OCGs [] >>", "<< /OCGs [] /D << >> >>");
    each_edit(1, catalog, content, Change::OptionalContent);
    let intents = ("/OutputIntents", "[<< /S /GTS_PDFA1 >>]", "[<< /S /GTS_PDFX >>]");
    each_edit(1, catalog, intents, Change::OutputIntent);
    each_edit(3, page, intents, Change::OutputIntent);
}

#[test]
fn an_aa_in_an_annotation_is_an_action_apart_from_the_annotation() {
    let note = |more: &str| format!("<< {HIGHLIGHT} {more} >>");
    let pdf = || {
        let pdf = signed_with(&[]);
        update(pdf, &[(7, &note("")), (3, &page("/Annots [7 0 R]"))])
    };
    let aa = note(&format!("/AA << /E {URI} >>"));
    let with_aa = update(pdf(), &[(7, &aa)]);
    assert_eq!(last(with_aa.clone()), [Change::AutomaticAction(Edit::Added)]);
    let removed = update(with_aa, &[(7, &note(""))]);
    assert_eq!(last(removed), [Change::AutomaticAction(Edit::Removed)]);
    // Along with the annotation, each is a change.
    let new = update(signed_with(&[]), &[(7, &aa), (3, &page("/Annots [7 0 R]"))]);
    let both = [Change::AutomaticAction(Edit::Added), Change::AnnotationAdded { page: 1 }];
    assert_eq!(last(new), both);
}

#[test]
fn a_script_in_the_action_of_an_annotation_is_a_script() {
    let link = |action: &str| format!("<< /Type /Annot /Subtype /Link /Rect [0 0 1 1] /A {action} >>");
    let pdf = || update(signed_with(&[]), &[(7, &link(URI)), (3, &page("/Annots [7 0 R]"))]);
    let scripted = update(pdf(), &[(7, &link(JS))]);
    assert_eq!(last(scripted), [Change::Script(Edit::Added)]);
    let next = URI.replace(">>", &format!("/Next [{JS}] >>"));
    let chained = update(pdf(), &[(7, &link(&next))]);
    assert_eq!(last(chained), [Change::Script(Edit::Added)]);
    // Another action stays a change of the annotation.
    let other = URI.replace("example", "invalid");
    let moved = update(pdf(), &[(7, &link(&other))]);
    assert_eq!(last(moved), [Change::AnnotationModified { page: 1 }]);
}

#[test]
fn a_file_attachment_annotation_is_an_attachment_too() {
    let note = format!("<< /Type /Annot /Subtype /FileAttachment /Rect [0 0 1 1] /FS {FILE} >>");
    let pdf = update(signed_with(&[]), &[(7, &note), (3, &page("/Annots [7 0 R]"))]);
    let both = [Change::Attachment(Edit::Added), Change::AnnotationAdded { page: 1 }];
    assert_eq!(last(pdf.clone()), both);
    let other = note.replace("a.txt", "b.txt");
    assert_eq!(last(update(pdf, &[(7, &other)])), [Change::Attachment(Edit::Modified)]);
}

/// A signed PDF with a text field, object 7, which is its own widget in the page.
fn with_field(more: &str) -> PdfBuilder {
    let field = format!("<< /Type /Annot /Subtype /Widget /FT /Tx /T (Text) /Rect [0 0 1 1] {more} >>");
    let form = [
        (4, "<< /FT /Sig /T (Approval) /V 5 0 R >>"),
        (5, SIGNATURE),
        (6, "<< /Fields [4 0 R 7 0 R] >>"),
    ];
    let page = page("/Annots [7 0 R]");
    let pdf = one_page("/AcroForm 6 0 R", &form).object(3, &page);
    pdf.object(7, &field).table(crate::pades_revisions::ROOT)
}

#[test]
fn an_aa_of_a_field_is_an_action_along_with_what_else_changes() {
    let aa = format!("/AA << /K {URI} >>");
    let added = Change::AutomaticAction(Edit::Added);
    let after = |more: &str| {
        let body = format!("<< /Type /Annot /Subtype /Widget /FT /Tx /T (Text) /Rect [0 0 1 1] {more} >>");
        last(update(with_field(""), &[(7, &body)]))
    };
    assert_eq!(after(&aa), std::slice::from_ref(&added));
    let filled = Change::FieldFilled { field: "Text".to_owned() };
    assert_eq!(after(&format!("/V (One) {aa}")), [filled, added.clone()]);
    // With a field that is added, too.
    let field = format!("<< /FT /Tx /T (Other) {aa} >>");
    let form = "<< /Fields [4 0 R 8 0 R] >>";
    let pdf = update(signed_with(&[]), &[(6, form), (8, &field)]);
    let new = Change::FieldAdded { field: "Other".to_owned() };
    assert_eq!(last(pdf), [new, added]);
}

#[test]
fn an_action_to_a_page_does_not_change_with_that_page() {
    let before = catalog("/OpenAction [3 0 R /Fit]");
    let pdf = update(signed_with(&[]), &[(1, &before)]);
    let pdf = update(pdf, &[(7, &format!("<< {HIGHLIGHT} >>")), (3, &page("/Annots [7 0 R]"))]);
    assert_eq!(last(pdf), [Change::AnnotationAdded { page: 1 }]);
}

#[test]
fn a_change_under_names_that_is_none_of_these_is_unrecognized() {
    let unrecognized = |path: &str| Change::Unrecognized {
        path: path.split('/').map(str::to_owned).collect(),
    };
    let dests = "/Names << /Dests << /Names [] >> >>";
    let changes = between(1, &catalog(""), &catalog(dests));
    assert_eq!(changes, [unrecognized("Names/Dests")]);
    // Beside a script, and in the tree of the scripts.
    let script = format!("/JavaScript << /Names [(a) {JS}] >>");
    let both = catalog(&format!("/Names << {script} /AP << >> >>"));
    let added = Change::Script(Edit::Added);
    assert_eq!(between(1, &catalog(""), &both), [added, unrecognized("Names/AP")]);
    let one = catalog(&format!("/Names << {script} >>"));
    let dests = catalog(&format!("/Names << {script} /Dests << >> >>"));
    assert_eq!(between(1, &one, &dests), [unrecognized("Names/Dests")]);
    // Nor is what is left hidden when the scripts go with it.
    let gone = catalog(&format!("/Names << {script} /Dests << >> >>"));
    let left = [Change::Script(Edit::Removed), unrecognized("Names")];
    assert_eq!(between(1, &gone, &catalog("")), left);
    let extra = catalog(&format!("/Names << /JavaScript << /Names [(a) {JS}] /Extra 1 >> >>"));
    let changes = between(1, &one, &extra);
    assert_eq!(changes, [Change::Script(Edit::Added)]);
}

#[test]
fn a_script_with_another_name_is_another_script() {
    let named = |name: &str| catalog(&format!("/Names << /JavaScript << /Names [({name}) {JS}] >> >>"));
    let both = [Change::Script(Edit::Added), Change::Script(Edit::Removed)];
    assert_eq!(between(1, &named("a"), &named("b")), both);
}

#[test]
fn the_scripts_of_a_tree_as_nested_as_a_pdf_may_have_are_read() {
    let changes = |levels: u32| {
        let link = |n: u32| (n, format!("<< /Kids [{} 0 R] >>", n + 1));
        let mut nodes: Vec<_> = (10..10 + levels).map(link).collect();
        nodes.push((10 + levels, format!("<< /Names [(a) {JS}] >>")));
        nodes.push((1, catalog("/Names << /JavaScript 10 0 R >>")));
        let nodes: Vec<_> = nodes.iter().map(|(n, body)| (*n, body.as_str())).collect();
        let pdf = update(signed_with(&[]), &nodes).build();
        let revisions = Document::open(&pdf).unwrap().revisions_after_signing();
        revisions[0].changes().map(<[_]>::to_vec).map_err(Clone::clone)
    };
    assert_eq!(changes(64), Ok(vec![Change::Script(Edit::Added)]));
    assert_eq!(changes(65), Err(PdfError::Limit("the nesting of objects")));
}

#[test]
fn an_action_is_a_script_by_its_type_or_by_its_code() {
    let link = |action: &str| format!("<< /Type /Annot /Subtype /Link /Rect [0 0 1 1] /A {action} >>");
    for action in ["<< /S /JavaScript >>", "<< /S /Rendition /JS (app.alert\\(1\\)) >>"] {
        let pdf = update(signed_with(&[]), &[(7, &link(URI)), (3, &page("/Annots [7 0 R]"))]);
        let scripted = update(pdf, &[(7, &link(action))]);
        assert_eq!(last(scripted), [Change::Script(Edit::Added)], "{action}");
    }
}

#[test]
fn the_actions_that_two_fields_with_the_same_name_swap_are_modified() {
    let field = |action: &str| format!("<< /FT /Tx /T (Text) /AA << /K {action} >> >>");
    let (one, other) = (field(URI), field(JS));
    let form = "<< /Fields [4 0 R 7 0 R 8 0 R] >>";
    let pdf = update(signed_with(&[]), &[(6, form), (7, &one), (8, &other)]);
    let swapped = update(pdf, &[(7, &other), (8, &one)]);
    assert_eq!(last(swapped), [Change::AutomaticAction(Edit::Modified)]);
}

#[test]
fn an_aa_of_an_annotation_is_told_once_though_something_else_refers_to_it() {
    let note = |more: &str| format!("<< {HIGHLIGHT} {more} >>");
    let extra = catalog("/Extra 7 0 R");
    let page = page("/Annots [7 0 R]");
    let pdf = update(signed_with(&[]), &[(1, &extra), (3, &page), (7, &note(""))]);
    let with_aa = update(pdf, &[(7, &note(&format!("/AA << /E {URI} >>")))]);
    assert_eq!(last(with_aa), [Change::AutomaticAction(Edit::Added)]);
}

#[test]
fn a_widget_that_loses_its_action_on_becoming_a_field_is_modified_though_a_copy_keeps_it() {
    let widget = "/Type /Annot /Subtype /Widget /Rect [0 0 1 1]";
    let with_aa = format!("<< {widget} /AA << /K {URI} >> >>");
    let pages = "<< /Type /Pages /Kids [3 0 R 9 0 R] /Count 2 >>";
    let (shown, copied) = (page("/Annots [7 0 R]"), page("/Annots [8 0 R]"));
    let before = [(2, pages), (3, &*shown), (9, &*shown), (7, &*with_aa)];
    let pdf = update(signed_with(&[]), &before);
    let field = format!("<< {widget} /FT /Tx /T (Text) >>");
    let form = "<< /Fields [4 0 R 7 0 R] >>";
    let pdf = update(pdf, &[(6, form), (7, &field), (8, &with_aa), (9, &copied)]);
    let added = Change::FieldAdded { field: "Text".to_owned() };
    assert_eq!(last(pdf), [added, Change::AnnotationModified { page: 1 }]);
}
