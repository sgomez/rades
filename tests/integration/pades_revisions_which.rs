//! Which page, field or annotation is which of the revision before, where it could be another.

use crate::pades_revisions::{last, update};
use crate::pades_revisions_crossed::{page, signed};
use crate::pades_revisions_fields::unrecognized;

use rades::pades::{Change, Edit};

const TEXT: &str = "<< /Subtype /Widget /FT /Tx /T (Text) /Rect [0 0 9 9] >>";
const EMPTY: &str = "<< /Subtype /Widget /FT /Sig /T (Other) /Rect [0 0 9 9] >>";
const APPROVAL: &str = "<< /Subtype /Widget /FT /Sig /T (Approval) /V 5 0 R /Rect [0 0 9 9] >>";
const OTHER_SIGNATURE: &str = "<< /SubFilter /ETSI.CAdES.detached /Contents <3001> >>";
const NOTE: &str = "<< /Subtype /Text /Rect [20 20 30 30] >>";
const MODIFIED: Change = Change::AnnotationModified { page: 1 };

fn altered(field: &str) -> Change {
    let field = field.to_owned();
    Change::SignatureAltered { field }
}

fn form(fields: &str) -> String {
    format!("<< /Fields [{fields}] >>")
}

/// A page tree with a wrong `/Count`, which not every reader takes in the same way.
fn faulty(kids: &str) -> String {
    format!("<< /Type /Pages /Kids [{kids}] /Count 9 >>")
}

#[test]
fn the_annotations_of_each_page_are_compared_though_the_page_tree_has_a_fault() {
    let tree = faulty("3 0 R 12 0 R");
    let pdf = signed(["", "7 0 R"], "", &[(2, &tree), (7, NOTE)]);
    let moved = NOTE.replace("20 20", "10 10");
    let changes = last(update(pdf, &[(7, &moved)]));
    assert_eq!(changes, [Change::AnnotationModified { page: 2 }]);
}

#[test]
fn a_page_under_another_number_in_a_tree_with_a_fault_is_the_one_in_its_place() {
    let tree = faulty("3 0 R 12 0 R");
    let pdf = signed(["7 0 R", ""], "", &[(2, &tree), (7, NOTE)]);
    let tree = faulty("20 0 R 12 0 R");
    let changes = last(update(pdf.clone(), &[(2, &tree), (20, &page(""))]));
    assert!(changes.contains(&Change::AnnotationRemoved { page: 1 }), "{changes:?}");
    // The one in its place is still there, after it.
    let tree = faulty("20 0 R 3 0 R 12 0 R");
    let changes = last(update(pdf, &[(2, &tree), (20, &page(""))]));
    assert!(!changes.contains(&Change::AnnotationRemoved { page: 1 }), "{changes:?}");
}

#[test]
fn a_signature_that_goes_to_a_new_first_page_is_altered() {
    let pdf = signed(["4 0 R", ""], "", &[(4, APPROVAL)]);
    let tree = "<< /Type /Pages /Kids [20 0 R 3 0 R 12 0 R] /Count 3 >>";
    let first = page("4 0 R").replace("200 200", "200 300");
    let objects = [(2, tree), (3, &*page("")), (20, &*first)];
    let changes = last(update(pdf, &objects));
    assert_eq!(changes, [Change::PageAdded { page: 1 }, altered("Approval")]);
}

#[test]
fn a_script_that_goes_to_another_field_of_the_same_name_changes_both_annotations() {
    let field = |kid: u32, more: &str| {
        format!("<< /Subtype /Widget /FT /Btn /T (One) /Rect [0 0 9 9] /Kids [{kid} 0 R] {more} >>")
    };
    let script = "/A << /S /JavaScript /JS (a) >>";
    let widget = "<< /Subtype /Widget /Rect [0 0 9 9] >>";
    let objects = [(7, &*field(9, script)), (8, &*field(10, "")), (9, widget), (10, widget)];
    let pdf = signed(["7 0 R 8 0 R", ""], "7 0 R 8 0 R", &objects);
    let objects = [(6, &*form("4 0 R 8 0 R 7 0 R")), (7, &*field(9, "")), (8, &*field(10, script))];
    let changes = last(update(pdf, &objects));
    assert_eq!(changes, [MODIFIED, MODIFIED]);
}

#[test]
fn an_action_on_a_field_that_is_also_an_annotation_follows_the_field() {
    let field = |name: &str, kid: u32, text: &str| {
        let entries = format!("/FT /Tx /T ({name}) /Kids [{kid} 0 R] /Contents ({text})");
        format!("<< /Subtype /Widget /Rect [0 0 9 9] {entries} >>")
    };
    let widget = "<< /Subtype /Widget /Rect [0 0 9 9] >>";
    let hide = |id: u32| {
        let action = format!("/OpenAction << /S /Hide /T {id} 0 R >>");
        format!("<< /Type /Catalog /Pages 2 0 R /AcroForm 6 0 R {action} >>")
    };
    let (one, two) = (field("One", 9, "a"), field("Two", 10, "a"));
    let objects = [(1, &*hide(7)), (7, &*one), (8, &*two), (9, widget), (10, widget)];
    let pdf = signed(["7 0 R 8 0 R", ""], "7 0 R 8 0 R", &objects);
    // The fields exchange their objects.
    let (one, two) = (field("One", 9, "b"), field("Two", 10, "b"));
    let after = |target: u32| {
        let objects = [(1, &*hide(target)), (7, &*two), (8, &*one)];
        last(update(pdf.clone(), &objects))
    };
    let changed = Change::AutomaticAction(Edit::Modified);
    assert!(!after(8).contains(&changed), "{:?}", after(8));
    assert!(after(7).contains(&changed), "{:?}", after(7));
}

#[test]
fn a_new_field_is_not_told_by_its_widget_too_where_another_left_the_page() {
    let pdf = signed(["7 0 R 11 0 R", ""], "7 0 R", &[(7, TEXT), (11, NOTE)]);
    let fields = form("4 0 R 7 0 R 9 0 R");
    let objects = [(3, &*page("11 0 R 9 0 R")), (6, &*fields), (9, EMPTY)];
    let changes = last(update(pdf, &objects));
    let field = "Other".to_owned();
    let added = Change::SignatureFieldAdded { field };
    assert_eq!(changes, [added, unrecognized("Pages/Kids/0/Annots/0")]);
}

#[test]
fn signing_an_empty_field_may_put_it_on_a_page_but_not_take_it_off() {
    let filled = EMPTY.replace(" >>", " /V 8 0 R >>");
    let after = |before: &str, now: &str| {
        let pdf = signed([before, ""], "7 0 R", &[(7, EMPTY)]);
        let objects = [(3, &*page(now)), (7, &*filled), (8, OTHER_SIGNATURE)];
        last(update(pdf, &objects))
    };
    let signature = Change::SignatureAdded {
        field: "Other".to_owned(),
        new_field: false,
    };
    assert_eq!(after("", "7 0 R"), std::slice::from_ref(&signature));
    let left = unrecognized("Pages/Kids/0/Annots/0");
    assert_eq!(after("7 0 R", ""), [signature, left]);
}

#[test]
fn a_signature_replaced_by_a_field_off_the_page_is_not_told_there_too() {
    let pdf = signed(["4 0 R", ""], "", &[(4, APPROVAL)]);
    let text = TEXT.replace("(Text)", "(Approval)");
    let changes = last(update(pdf, &[(3, &page("")), (4, &text)]));
    let field = "Approval".to_owned();
    let other = ["FT", "V"].map(|key| unrecognized(&format!("AcroForm/Fields/0/{key}")));
    assert_eq!(changes, [&[Change::SignatureRemoved { field }], &other[..]].concat());
}

#[test]
fn a_signature_that_goes_to_an_empty_field_put_on_the_page_is_not_told_there_too() {
    let pdf = signed(["", ""], "7 0 R", &[(7, EMPTY)]);
    let filled = EMPTY.replace(" >>", " /V 5 0 R >>");
    let objects = [(3, &*page("7 0 R")), (6, &*form("7 0 R")), (7, &*filled)];
    let value = unrecognized("AcroForm/Fields/0/V");
    assert_eq!(last(update(pdf, &objects)), [altered("Approval"), value]);
}
