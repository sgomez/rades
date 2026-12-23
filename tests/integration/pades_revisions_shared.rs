//! What two objects have in common, and new objects of which only a part is known.

use crate::pades_revisions::{last, update};
use crate::pades_revisions_crossed::{page, signed};
use crate::pades_revisions_fields::unrecognized;

use rades::pades::{Change, Edit};

const NOTE: &str = "<< /Subtype /Text /Rect [20 20 30 30] >>";
const CATALOG: &str = "<< /Type /Catalog /Pages 2 0 R /AcroForm 6 0 R >>";

fn text(name: &str, more: &str) -> String {
    format!("<< /Subtype /Widget /FT /Tx /T ({name}) /Rect [0 0 9 9] {more} >>")
}

#[test]
fn what_two_fields_show_through_others_redraws_both() {
    let look = "/AP << /N 10 0 R >>";
    let (one, two) = (text("One", look), text("Two", look));
    let form = "<< /Subtype /Form /BBox [0 0 9 9] /Resources << /XObject << /X 11 0 R >> >> /Length 5 >>\nstream\n/X Do\nendstream";
    let mark = |colour: u32| {
        format!("<< /Subtype /Form /BBox [0 0 9 9] /Length 3 >>\nstream\n{colour} g\nendstream")
    };
    let objects = [(7, &*one), (8, &*two), (10, form), (11, &*mark(1))];
    let pdf = signed(["7 0 R 8 0 R", ""], "7 0 R 8 0 R", &objects);
    let redrawn = |field: &str| Change::FieldAppearanceChanged { field: field.to_owned() };
    assert_eq!(last(update(pdf, &[(11, &mark(0))])), [redrawn("One"), redrawn("Two")]);
}

#[test]
fn a_new_list_of_annotations_differs_only_in_what_no_change_explains() {
    let field = text("Text", "");
    let bare = page("").replace("/Annots []", "");
    let pdf = signed(["", ""], "7 0 R", &[(3, &bare), (7, &field)]);
    let new = "<< /Subtype /Widget /FT /Sig /T (Other) /Rect [0 0 0 0] >>";
    let form = "<< /Fields [4 0 R 7 0 R 8 0 R] >>";
    let found = last(update(pdf, &[(3, &page("8 0 R 7 0 R")), (6, form), (8, new)]));
    let added = Change::SignatureFieldAdded { field: "Other".to_owned() };
    assert_eq!(found, [added, unrecognized("Pages/Kids/0/Annots/1")]);
}

#[test]
fn a_new_stream_where_a_dictionary_belongs_is_unrecognized_as_a_whole() {
    let catalog = CATALOG.replace(">>", "/Names 7 0 R >>");
    let names = "<< /AP << >> /Length 4 >>\nstream\ndata\nendstream";
    let found = last(update(signed(["", ""], "", &[]), &[(1, &catalog), (7, names)]));
    assert_eq!(found, [unrecognized("Names")]);
}

#[test]
fn an_annotation_that_becomes_a_stream_is_modified() {
    let note = NOTE.replace(">>", "/Length 4 >>");
    let pdf = signed(["8 0 R", ""], "", &[(8, &note)]);
    let found = last(update(pdf, &[(8, &format!("{note}\nstream\ndata\nendstream"))]));
    assert_eq!(found, [Change::AnnotationModified { page: 1 }]);
}

#[test]
fn an_entry_that_is_twice_in_an_annotation_is_compared_with_both_values() {
    let note = |style: &str| NOTE.replace(">>", &format!("/BS << /S /S /S {style} >> >>"));
    let pdf = signed(["8 0 R", ""], "", &[(8, &note("/D"))]);
    assert_eq!(last(update(pdf.clone(), &[(8, &note("/D"))])), []);
    assert_eq!(last(update(pdf, &[(8, &note("/B"))])), [Change::AnnotationModified { page: 1 }]);
}

#[test]
fn an_action_changes_with_a_target_that_joins_a_page_only_if_it_was_something_else() {
    let hide = CATALOG.replace(">>", "/OpenAction << /S /Hide /T 7 0 R >> >>");
    let added = Change::AnnotationAdded { page: 1 };
    let changed = Change::AutomaticAction(Edit::Modified);
    let joins = |before: &str| {
        let pdf = signed(["", ""], "", &[(1, &hide), (7, before)]);
        last(update(pdf, &[(3, &page("7 0 R")), (7, NOTE)]))
    };
    for unused in ["null", NOTE] {
        assert_eq!(joins(unused), std::slice::from_ref(&added), "{unused}");
    }
    for other in ["(Text)", "<< /Contents (a) >>", &*format!("{}\nstream\ndata\nendstream", NOTE.replace(">>", "/Length 4 >>"))] {
        assert_eq!(joins(other), [changed.clone(), added.clone()], "{other}");
    }
}
