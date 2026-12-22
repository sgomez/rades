//! Actions whose targets are in an array that is an object of its own.

use crate::pades_revisions::{last, update};
use crate::pades_revisions_crossed::{page, signed};

use rades::pades::{Change, Edit};

const NOTE: &str = "<< /Subtype /Text /Rect [0 0 9 9] >>";
const FIELD: &str = "<< /FT /Tx /T (One) /Subtype /Widget /Rect [0 0 9 9] >>";
const PARENT: &str = "<< /FT /Tx /T (One) /Kids [9 0 R] >>";
const WIDGET: &str = "<< /Subtype /Widget /Rect [0 0 9 9] /Parent 7 0 R >>";
const CHANGED: Change = Change::AutomaticAction(Edit::Modified);

fn catalog(entry: &str) -> String {
    format!("<< /Type /Catalog /Pages 2 0 R /AcroForm 6 0 R {entry} >>")
}

fn filled(field: &str) -> (String, Change) {
    let field = field.replacen("(One)", "(One) /V (a)", 1);
    (field, Change::FieldFilled { field: "One".to_owned() })
}

#[test]
fn an_action_does_not_change_when_an_annotation_in_its_array_moves_or_goes() {
    let action = catalog("/OpenAction << /S /Hide /T 20 0 R >>");
    let objects = [(1, &*action), (7, NOTE), (20, "[7 0 R]")];
    let pdf = signed(["7 0 R", ""], "", &objects);
    let moved = last(update(pdf.clone(), &[(7, &NOTE.replace("0 0", "5 5"))]));
    assert_eq!(moved, [Change::AnnotationModified { page: 1 }]);
    let gone = last(update(pdf, &[(3, &page("")), (7, "null")]));
    assert_eq!(gone, [Change::AnnotationRemoved { page: 1 }]);
}

#[test]
fn an_action_does_not_change_when_a_field_in_its_array_is_filled_in() {
    let submit = "/S /SubmitForm /F (x) /Fields 20 0 R";
    let reset = "/S /JavaScript /JS (a) /Next << /S /ResetForm /Fields 20 0 R >>";
    for (field, shown) in [(FIELD, "7 0 R"), (PARENT, "9 0 R")] {
        let (after, change) = filled(field);
        let base = [(7, field), (9, WIDGET), (20, "[7 0 R]")];
        for action in [submit, "/S /Hide /T 20 0 R"] {
            let all = catalog(&format!("/AA << /WS << {action} >> >>"));
            let other = format!("<< /FT /Tx /T (Two) /AA << /K << {action} >> >> >>");
            for extra in [(1, &*all), (8, &*other)] {
                let objects = [&base[..], &[(8, "<< /FT /Tx /T (Two) >>"), extra]].concat();
                let pdf = signed([shown, ""], "7 0 R 8 0 R", &objects);
                let found = last(update(pdf, &[(7, &after)]));
                assert_eq!(found, std::slice::from_ref(&change), "{extra:?}");
            }
        }
        let button = format!("<< /FT /Btn /T (Two) /Subtype /Widget /Rect [9 9 20 20] /A << {reset} >> >>");
        let objects = [&base[..], &[(8, &button)]].concat();
        let pdf = signed([&format!("{shown} 8 0 R"), ""], "7 0 R 8 0 R", &objects);
        assert_eq!(last(update(pdf, &[(7, &after)])), [change]);
    }
}

#[test]
fn an_action_whose_array_names_another_target_is_a_change() {
    let two = FIELD.replace("One", "Two");
    for action in ["/S /Hide /T 20 0 R", "/S /SubmitForm /F (x) /Fields 20 0 R"] {
        let action = catalog(&format!("/OpenAction << {action} >>"));
        let objects = [(1, &*action), (7, FIELD), (8, &two), (20, "[7 0 R]")];
        let pdf = signed(["7 0 R 8 0 R", ""], "7 0 R 8 0 R", &objects);
        for array in ["[8 0 R]", "[7 0 R 8 0 R]", "[]"] {
            let found = last(update(pdf.clone(), &[(20, array)]));
            assert_eq!(found, [CHANGED], "{array}");
        }
    }
}

#[test]
fn the_array_of_an_action_may_be_written_in_it_or_apart() {
    let action = |array: &str| catalog(&format!("/OpenAction << /S /Hide /T {array} >>"));
    let (after, change) = filled(FIELD);
    for (one, other) in [("20 0 R", "[7 0 R]"), ("[7 0 R]", "20 0 R"), ("20 0 R", "21 0 R")] {
        let objects = [(1, &*action(one)), (7, FIELD), (20, "[7 0 R]"), (21, "[7 0 R]")];
        let pdf = signed(["7 0 R", ""], "7 0 R", &objects);
        let found = last(update(pdf, &[(1, &action(other)), (7, &after)]));
        assert_eq!(found, std::slice::from_ref(&change), "{one} {other}");
    }
}

#[test]
fn an_array_that_is_also_something_else_is_compared_there_by_what_it_holds() {
    let (after, change) = filled(FIELD);
    for entry in ["/A 20 0 R", "/X 20 0 R", "/Next << /S /GoToE /T 20 0 R >>"] {
        let action = format!("/OpenAction << /S /SubmitForm /F (x) /Fields 20 0 R {entry} >>");
        let objects = [(1, &*catalog(&action)), (7, FIELD), (20, "[7 0 R]")];
        let pdf = signed(["7 0 R", ""], "7 0 R", &objects);
        let found = last(update(pdf, &[(7, &after)]));
        assert_eq!(found, [change.clone(), CHANGED], "{entry}");
    }
}

#[test]
fn an_array_that_holds_itself_ends() {
    let action = catalog("/OpenAction << /S /Hide /T 20 0 R >>");
    let objects = [(1, &*action), (7, FIELD), (20, "[20 0 R 20 0 R 7 0 R]")];
    let pdf = signed(["7 0 R", ""], "7 0 R", &objects);
    let (after, change) = filled(FIELD);
    assert_eq!(last(update(pdf, &[(7, &after)])), [change]);
}
