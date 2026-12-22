//! Changes of two kinds that meet in one object, where neither may hide the other.

use crate::pades_revisions::{SIGNATURE, SIGNED, last, update};
use crate::pades_revisions_fields::unrecognized;

use common::pdf::{PdfBuilder, one_page};
use rades::pades::{Change, Edit};

use crate::common;

type Objects<'a> = &'a [(u32, &'a str)];
/// Makes an annotation from what tells it from others and its entry.
type Make<'a> = &'a dyn Fn(&str, &str) -> String;

const TEXT: &str = "<< /Subtype /Widget /FT /Tx /T (Text) /V (100 EUR) /Rect [0 0 9 9] >>";
const NOTE: &str = "<< /Subtype /Text /Rect [20 20 30 30] >>";
const COVER: &str = "<< /Subtype /Widget /Rect [0 0 200 200] /AP << /N 10 0 R >> >>";
const DRAWN: &str = "<< /Subtype /Form /BBox [0 0 9 9] /Length 3 >>\nstream\n1 g\nendstream";
const REDRAWN: &str = "<< /Subtype /Form /BBox [0 0 9 9] /Length 3 >>\nstream\n0 g\nendstream";

pub fn page(annotations: &str) -> String {
    let page = "/Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Resources << >>";
    format!("<< {page} /Annots [{annotations}] >>")
}

fn form(fields: &str) -> String {
    format!("<< /Fields [4 0 R {fields}] >>")
}

/// A signed PDF with the pages 3 and 12, which have these annotations, and these fields and objects.
pub fn signed(pages: [&str; 2], fields: &str, objects: Objects<'_>) -> PdfBuilder {
    let (one, two, form) = (page(pages[0]), page(pages[1]), form(fields));
    let kids = "<< /Type /Pages /Kids [3 0 R 12 0 R] /Count 2 >>";
    let base = [(2, kids), (3, &*one), (12, &*two), (4, SIGNED), (5, SIGNATURE), (6, &*form)];
    let pdf = one_page("/AcroForm 6 0 R", &[]);
    PdfBuilder::after(update(pdf, &[&base, objects].concat()).build())
}

/// The changes to a PDF with the field `Text`, object 7, and an annotation, object 11.
fn after(pages: [&str; 2], fields: &str, objects: Objects<'_>) -> Vec<Change> {
    let pdf = signed(["7 0 R 11 0 R", ""], "7 0 R", &[(7, TEXT), (11, NOTE), (10, DRAWN)]);
    let (one, two, form) = (page(pages[0]), page(pages[1]), form(fields));
    let revision = [(3, &*one), (12, &*two), (6, &*form)];
    last(update(pdf, &[&revision, objects].concat()))
}

#[test]
fn a_field_under_another_number_is_no_change_where_it_was() {
    let found = after(["8 0 R 11 0 R", ""], "8 0 R", &[(8, TEXT)]);
    assert_eq!(found, []);
}

#[test]
fn a_field_under_another_number_does_not_leave_its_page_in_silence() {
    let left = unrecognized("Pages/Kids/0/Annots/0");
    let gone = after(["11 0 R", ""], "8 0 R", &[(8, TEXT)]);
    assert_eq!(gone, std::slice::from_ref(&left));
    let moved = after(["11 0 R", "8 0 R"], "8 0 R", &[(8, TEXT)]);
    assert_eq!(moved, [left.clone(), unrecognized("Pages/Kids/1/Annots/0")]);

    let field = |kid: u32| format!("<< /FT /Tx /T (Text) /V (100 EUR) /Kids [{kid} 0 R] >>");
    let widget = "<< /Subtype /Widget /Parent 7 0 R /Rect [0 0 9 9] >>";
    let pdf = signed(["8 0 R 11 0 R", ""], "7 0 R", &[(7, &field(8)), (8, widget), (11, NOTE)]);
    let copied = |annotations: &str| {
        let objects = [(3, &*page(annotations)), (7, &*field(9)), (9, widget)];
        last(update(pdf.clone(), &objects))
    };
    assert_eq!(copied("9 0 R 11 0 R"), []);
    assert_eq!(copied("11 0 R"), [left]);
}

#[test]
fn a_copy_in_the_place_of_a_field_does_not_hide_that_it_left() {
    let found = after(["9 0 R 11 0 R", ""], "8 0 R", &[(8, TEXT), (9, TEXT)]);
    let field = "Text".to_owned();
    let moved = Change::FieldAppearanceChanged { field };
    assert_eq!(found, [Change::AnnotationAdded { page: 1 }, moved]);
}

#[test]
fn a_widget_of_no_field_under_the_old_number_of_one_is_an_annotation() {
    let found = after(["8 0 R 7 0 R 11 0 R", ""], "8 0 R", &[(8, TEXT), (7, COVER)]);
    assert_eq!(found, [Change::AnnotationAdded { page: 1 }]);
}

#[test]
fn an_annotation_whose_object_a_new_field_takes_is_gone_unless_it_stays() {
    let shown = "<< /Subtype /Widget /Rect [0 0 9 9] /AP << /N 10 0 R >> >>";
    let pdf = signed(["7 0 R", ""], "", &[(7, shown), (10, DRAWN)]);
    let after = |annotations: &str, field: &str| {
        let objects = [(3, &*page(annotations)), (6, &*form("7 0 R")), (7, field)];
        last(update(pdf.clone(), &objects))
    };
    let added = Change::SignatureFieldAdded { field: "Other".to_owned() };
    let field = shown.replace(" >> >>", " >> /FT /Sig /T (Other) >>");
    assert_eq!(after("7 0 R", &field), std::slice::from_ref(&added));
    let hidden = "<< /Subtype /Widget /Rect [0 0 0 0] /FT /Sig /T (Other) >>";
    let modified = Change::AnnotationModified { page: 1 };
    assert_eq!(after("7 0 R", hidden), [added.clone(), modified]);
    let removed = Change::AnnotationRemoved { page: 1 };
    assert_eq!(after("", hidden), [added, removed]);
}

fn link(rect: &str, action: &str) -> String {
    format!("<< /Subtype /Link /Rect [{rect}] {action} >>")
}

#[test]
fn a_script_in_an_annotation_hides_no_action_of_another() {
    let script = link("0 0 9 9", "/A << /S /JavaScript /JS (a) >>");
    let good = "/A << /S /URI /URI (https://good.example) >>";
    let evil = good.replace("good", "evil");
    let modified = [Change::AnnotationModified { page: 1 }];
    let pdf = signed(["7 0 R 8 0 R", ""], "", &[(7, &script), (8, &link("9 9 20 20", good))]);
    assert_eq!(last(update(pdf, &[(8, &link("9 9 20 20", &evil))])), modified);
    // Nor when they are in the same place and their objects are exchanged.
    let same = |action: &str| link("0 0 9 9", action);
    let pdf = signed(["7 0 R 8 0 R", ""], "", &[(7, &script), (8, &same(good))]);
    let found = last(update(pdf, &[(8, &script), (7, &same(&evil))]));
    assert!(found.contains(&modified[0]), "{found:?}");
    // An /FS counts only in a file attachment.
    let pdf = signed(["7 0 R", ""], "", &[(7, &same(""))]);
    assert_eq!(last(update(pdf, &[(7, &same("/FS (a.txt)"))])), modified);
}

#[test]
fn a_script_under_the_old_number_of_a_field_hides_no_action_of_another() {
    let field = |name: &str, action: &str| {
        format!("<< /Subtype /Widget /FT /Btn /T ({name}) /Rect [0 0 9 9] /A << {action} >> >>")
    };
    let script = field("One", "/S /JavaScript /JS (a)");
    let other = |uri: &str| field("Two", &format!("/S /URI /URI ({uri})"));
    let pdf = signed(["7 0 R 8 0 R", ""], "7 0 R 8 0 R", &[(7, &script), (8, &other("good"))]);
    let numbers = "9 0 R 7 0 R";
    let after = |uri: &str| {
        let objects = [(3, &*page(numbers)), (6, &*form(numbers)), (9, &*script), (7, &*other(uri))];
        last(update(pdf.clone(), &objects))
    };
    assert_eq!(after("good"), []);
    assert_eq!(after("evil"), [unrecognized("AcroForm/Fields/2/A/URI")]);
}

#[test]
fn fields_that_exchange_their_objects_do_not_hide_their_new_actions() {
    let field = |name: &str, uri: &str| {
        let action = format!("/AA << /K << /S /URI /URI ({uri}) >> >>");
        format!("<< /FT /Tx /T ({name}) {action} >>")
    };
    let pdf = signed(["", ""], "7 0 R 8 0 R", &[(7, &field("One", "a")), (8, &field("Two", "b"))]);
    let after = |one: &str, two: &str| {
        let objects = [(6, &*form("8 0 R 7 0 R")), (8, &*field("One", one)), (7, &*field("Two", two))];
        last(update(pdf.clone(), &objects))
    };
    assert_eq!(after("a", "b"), []);
    assert_eq!(after("b", "a"), [Change::AutomaticAction(Edit::Modified)]);
}

/// The changes when object 8, also an annotation of the page, goes from one body to another in a
/// PDF with this in its catalog.
fn listed(entry: &str, before: &str, after: &str) -> Vec<Change> {
    let catalog = format!("<< /Type /Catalog /Pages 2 0 R /AcroForm 6 0 R {entry} >>");
    let pdf = signed(["8 0 R", ""], "", &[(1, &catalog), (8, before)]);
    last(update(pdf, &[(8, after)]))
}

#[test]
fn what_an_annotation_shares_with_a_script_or_a_file_is_compared_there_too() {
    let modified = Change::AnnotationModified { page: 1 };
    let action = "/OpenAction << /S /JavaScript /JS 8 0 R >>";
    let script = [Change::AutomaticAction(Edit::Modified), modified.clone()];
    assert_eq!(listed(action, DRAWN, REDRAWN), script);

    let names = "/Names << /EmbeddedFiles << /Names [(a) << /EF << /F 8 0 R >> >>] >> >>";
    let file = [Change::Attachment(Edit::Modified), modified];
    assert_eq!(listed(names, DRAWN, REDRAWN), file);
    // Though it looks like an annotation.
    let bytes = |text: &str| format!("<< /Subtype /Text /Rect [0 0 9 9] /Bytes ({text}) >>");
    assert_eq!(listed(names, &bytes("a"), &bytes("b")), file);
}

#[test]
fn an_action_on_an_annotation_does_not_change_with_it() {
    let note = |more: &str| format!("<< /Subtype /Text /Rect [0 0 9 9] {more} >>");
    for target in ["8 0 R", "[8 0 R]"] {
        let action = format!("/OpenAction << /S /Hide /T {target} >>");
        let found = listed(&action, &note(""), &note("/Contents (a)"));
        assert_eq!(found, [Change::AnnotationModified { page: 1 }]);
    }
    // A name in an object of its own is no annotation.
    let found = listed("/OpenAction << /S /Hide /T 8 0 R >>", "(One)", "(Two)");
    assert!(found.contains(&Change::AutomaticAction(Edit::Modified)), "{found:?}");
}

#[test]
fn the_stamp_of_a_signature_that_is_also_an_annotation_is_still_of_the_signature() {
    let widget = "<< /Subtype /Widget /FT /Sig /T (Approval) /V 5 0 R /Rect [0 0 9 9] /AP << /N 9 0 R >> >>";
    let pdf = signed(["4 0 R 9 0 R", ""], "", &[(4, widget), (9, DRAWN)]);
    let field = "Approval".to_owned();
    let altered = Change::SignatureAltered { field };
    let found = last(update(pdf, &[(9, REDRAWN)]));
    assert_eq!(found, [altered, Change::AnnotationModified { page: 1 }]);
}

/// The changes when the annotations 7 and 8 of the page are now these.
fn exchanged(before: [&str; 2], after: [&str; 2]) -> Vec<Change> {
    let pdf = signed(["7 0 R 8 0 R", ""], "", &[(7, before[0]), (8, before[1])]);
    last(update(pdf, &[(7, after[0]), (8, after[1])]))
}

#[test]
fn annotations_with_the_same_key_do_not_exchange_what_they_run_in_silence() {
    let script = |name: &str| format!("/A << /S /JavaScript /JS ({name}) >>");
    let automatic = |name: &str| format!("/AA << /E << /S /URI /URI ({name}) >> >>");
    let file = |name: &str| format!("/FS << /F ({name}) >>");
    let [ran, acted, attached] = [Change::Script, Change::AutomaticAction, Change::Attachment];
    for (subtype, entry, change) in [
        ("Link", &script as &dyn Fn(&str) -> String, ran(Edit::Modified)),
        ("Link", &automatic, acted(Edit::Modified)),
        ("FileAttachment", &file, attached(Edit::Modified)),
    ] {
        let named = |rect: &str, entry: &str| {
            format!("<< /Subtype /{subtype} /NM (a) /Rect [{rect}] /Contents ({rect}) {entry} >>")
        };
        let placed = |text: &str, entry: &str| {
            format!("<< /Subtype /{subtype} /Rect [0 0 9 9] /Contents ({text}) {entry} >>")
        };
        let (a, b) = (entry("a"), entry("b"));
        for make in [&named as Make<'_>, &placed] {
            let (one, two) = ("0 0 9 9", "9 9 20 20");
            let before = [&*make(one, &a), &*make(two, &b)];
            let scripts = exchanged(before, [&make(one, &b), &make(two, &a)]);
            assert_eq!(scripts, std::slice::from_ref(&change));
            // The same, but it is the rest that is exchanged.
            let rest = exchanged(before, [&make(two, &a), &make(one, &b)]);
            assert_eq!(rest, std::slice::from_ref(&change));
            // Both are the same as before under other numbers.
            assert_eq!(exchanged(before, [before[1], before[0]]), []);
        }
        // Nor do they if nothing else tells one from the other.
        let same = [&*placed("", &a), &*placed("", &b)];
        assert_eq!(exchanged(same, [same[1], same[0]]), [change]);
    }
}

#[test]
fn a_script_that_goes_to_another_annotation_is_told() {
    let script = "/A << /S /JavaScript /JS (a) >>";
    let moved = [Change::Script(Edit::Added), Change::Script(Edit::Removed)];
    for name in ["/NM (a)", ""] {
        let with = format!("{name} {script}");
        let before = [&*link("0 0 9 9", &with), &*link("9 9 20 20", name)];
        let after = [&*link("0 0 9 9", name), &*link("9 9 20 20", &with)];
        assert_eq!(exchanged(before, after), moved);
        let rest = [&*link("9 9 20 20", &with), &*link("0 0 9 9", name)];
        assert_eq!(exchanged(before, rest), moved);
    }
}

#[test]
fn annotations_with_the_same_key_in_another_order_are_no_change() {
    let note = |text: &str| {
        let action = format!("/AA << /E << /S /URI /URI ({text}) >> >>");
        format!("<< /Subtype /Text /NM (a) /Rect [0 0 9 9] /Contents ({text}) {action} >>")
    };
    let catalog = "<< /Type /Catalog /Pages 2 0 R /AcroForm 6 0 R /OpenAction << /S /Hide /T 7 0 R >> >>";
    let objects = [(1, catalog), (7, &*note("a")), (8, &*note("b"))];
    let pdf = signed(["7 0 R 8 0 R", ""], "", &objects);
    assert_eq!(last(update(pdf, &[(3, &page("8 0 R 7 0 R"))])), []);
}

#[test]
fn hiding_another_annotation_with_the_same_key_is_a_change() {
    let hide = |target: u32| {
        let action = format!("/OpenAction << /S /Hide /T {target} 0 R >>");
        format!("<< /Type /Catalog /Pages 2 0 R /AcroForm 6 0 R {action} >>")
    };
    let changed = [Change::AutomaticAction(Edit::Modified)];
    for (one, two, fields) in [
        ("/Text /NM (a) /Rect [0 0 9 9]", "/Text /NM (a) /Rect [9 9 20 20]", ""),
        ("/Text /Rect [0 0 9 9]", "/Text /Rect [0 0 9 9] /Contents (b)", ""),
        ("/Widget /FT /Tx /T (One) /Rect [0 0 9 9]", "/Widget /FT /Tx /T (Two) /Rect [0 0 9 9]", "7 0 R 8 0 R"),
    ] {
        let [one, two] = [one, two].map(|entries| format!("<< /Subtype {entries} >>"));
        let objects = [(1, &*hide(7)), (7, &*one), (8, &*two)];
        let pdf = signed(["7 0 R 8 0 R", ""], fields, &objects);
        assert_eq!(last(update(pdf, &[(1, &hide(8))])), changed, "{one}");
    }
}

#[test]
fn the_target_of_an_action_that_hides_nothing_is_compared_by_what_it_holds() {
    let target = |name: &str| format!("<< /Subtype /Text /Rect [0 0 9 9] /R /C /N ({name}) >>");
    let found = |action: &str| listed(action, &target("good"), &target("evil"));
    let modified = Change::AnnotationModified { page: 1 };
    let changed = [Change::AutomaticAction(Edit::Modified), modified];
    assert_eq!(found("/OpenAction << /S /GoToE /D [0 /Fit] /T 8 0 R >>"), changed);
    let deeper = "/OpenAction << /S /Hide /T (a) /Next << /S /GoToE /T << /R /C /T 8 0 R >> >> >>";
    assert_eq!(found(deeper), changed);
}

#[test]
fn an_action_does_not_change_when_the_annotation_it_names_moves_or_goes() {
    let note = |rect: &str| format!("<< /Subtype /Text /Rect [{rect}] >>");
    let hide = "<< /S /Hide /T 7 0 R >>";
    let catalog = format!("<< /Type /Catalog /Pages 2 0 R /AcroForm 6 0 R /OpenAction {hide} >>");
    let other = link("9 9 20 20", &format!("/AA << /E {hide} >>"));
    let old = note("0 0 9 9");
    let (page_1, page_2) = (page("8 0 R"), page("7 0 R"));
    let changed = Change::AutomaticAction(Edit::Modified);
    let removed = Change::AnnotationRemoved { page: 1 };
    let added = Change::AnnotationAdded { page: 2 };
    for extra in [(1, &*catalog), (8, &*other)] {
        let link = link("9 9 20 20", "");
        let pdf = signed(["7 0 R 8 0 R", ""], "", &[(8, &link), (7, &old), extra]);
        let after = |objects: Objects<'_>| last(update(pdf.clone(), objects));
        let moved = after(&[(7, &note("5 5 9 9"))]);
        assert_eq!(moved, [Change::AnnotationModified { page: 1 }]);
        assert_eq!(after(&[(3, &page_1)]), std::slice::from_ref(&removed));
        assert_eq!(after(&[(3, &page_1), (7, "null")]), std::slice::from_ref(&removed));
        let elsewhere = after(&[(3, &page_1), (12, &page_2)]);
        assert_eq!(elsewhere, [removed.clone(), added.clone()]);
        // Then it hides the field with that name.
        let named = after(&[(3, &page_1), (7, "(Text)")]);
        assert_eq!(named, [changed.clone(), removed.clone()]);
        // The note is now another object, which nothing hides.
        let copied = after(&[(3, &page("9 0 R 8 0 R")), (9, &old)]);
        assert_eq!(copied, std::slice::from_ref(&changed));
    }
}

#[test]
fn an_action_does_not_change_when_the_field_it_names_is_filled_in() {
    let field = |name: &str, value: &str| format!("<< /FT /Tx /T ({name}) /Kids [9 0 R] {value} >>");
    let widget = "<< /Subtype /Widget /Rect [0 0 9 9] /Parent 7 0 R >>";
    let submit = |id: u32| format!("/S /SubmitForm /F (x) /Fields [{id} 0 R]");
    let hide = |id: u32| format!("/S /Hide /T {id} 0 R");
    let catalog = |action: &str| {
        let action = format!("/AA << /WS << {action} >> >>");
        format!("<< /Type /Catalog /Pages 2 0 R /AcroForm 6 0 R {action} >>")
    };
    let filled = Change::FieldFilled { field: "One".to_owned() };
    let changed = [Change::AutomaticAction(Edit::Modified)];
    for (before, other) in [(submit(7), submit(8)), (hide(7), hide(8)), (hide(7), hide(9))] {
        let (one, two) = (field("One", ""), "<< /FT /Tx /T (Two) >>");
        let objects = [(1, &*catalog(&before)), (7, &*one), (8, two), (9, widget)];
        let pdf = signed(["9 0 R", ""], "7 0 R 8 0 R", &objects);
        let after = |objects: Objects<'_>| last(update(pdf.clone(), objects));
        assert_eq!(after(&[(7, &field("One", "/V (a)"))]), std::slice::from_ref(&filled));
        assert_eq!(after(&[(1, &catalog(&other))]), changed);
    }
}

#[test]
fn an_action_on_an_annotation_of_two_pages_changes_only_if_it_leaves_one_to_a_copy() {
    let note = "<< /Subtype /Text /Rect [0 0 9 9] >>";
    let catalog = "<< /Type /Catalog /Pages 2 0 R /AcroForm 6 0 R /OpenAction << /S /Hide /T 7 0 R >> >>";
    let pdf = signed(["7 0 R", "7 0 R"], "", &[(1, catalog), (7, note)]);
    let changed = Change::AutomaticAction(Edit::Modified);
    let reordered = "<< /Type /Pages /Kids [12 0 R 3 0 R] /Count 2 >>";
    let found = last(update(pdf.clone(), &[(2, reordered)]));
    assert!(!found.contains(&changed), "{found:?}");
    // Nothing hides the copy that is now on the first page.
    let found = last(update(pdf, &[(3, &page("8 0 R")), (8, note)]));
    assert_eq!(found, [changed]);
}

#[test]
fn an_action_changes_with_its_target_only_if_that_is_now_something_else() {
    let catalog = |action: &str| {
        format!("<< /Type /Catalog /Pages 2 0 R /AcroForm 6 0 R /OpenAction << {action} >> >>")
    };
    let hide = catalog("/S /Hide /T 7 0 R");
    let changed = Change::AutomaticAction(Edit::Modified);

    let view = catalog("/S /GoTo3DView /TA 7 0 R");
    let pdf = signed(["7 0 R", ""], "", &[(1, &view), (7, NOTE)]);
    let moved = last(update(pdf, &[(7, &NOTE.replace("20 20", "10 10"))]));
    assert_eq!(moved, [Change::AnnotationModified { page: 1 }]);

    let shown = "<< /Subtype /Widget /Rect [0 0 9 9] >>";
    let field = shown.replace(" >>", " /FT /Sig /T (Other) >>");
    let pdf = signed(["7 0 R", ""], "", &[(1, &hide), (7, shown)]);
    let taken = |one: &str, two: &str| {
        let (one, two, form) = (page(one), page(two), form("7 0 R"));
        last(update(pdf.clone(), &[(3, &one), (12, &two), (6, &form), (7, &field)]))
    };
    assert!(!taken("7 0 R", "").contains(&changed));
    assert!(taken("", "7 0 R").contains(&changed));

    // The widget of a field gets an object of its own, or the field does.
    let pdf = signed(["7 0 R", ""], "7 0 R", &[(1, &hide), (7, TEXT)]);
    let apart = |field: u32, widget: u32| {
        let (one, form) = (page(&format!("{widget} 0 R")), form(&format!("{field} 0 R")));
        let holder = format!("<< /FT /Tx /T (Text) /V (100 EUR) /Kids [{widget} 0 R] >>");
        let shown = format!("<< /Subtype /Widget /Rect [0 0 9 9] /Parent {field} 0 R >>");
        let objects = [(3, &*one), (6, &*form), (field, &*holder), (widget, &*shown)];
        last(update(pdf.clone(), &objects))
    };
    for found in [apart(7, 9), apart(9, 7)] {
        assert!(!found.contains(&changed), "{found:?}");
    }
}
