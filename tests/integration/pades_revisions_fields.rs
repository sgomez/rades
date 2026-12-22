//! The form fields that a revision fills in, redraws or adds, as changes.

use crate::pades_revisions::{last, signed_with, update};

use rades::pades::Change;

const FORM: &str = "<< /Fields [4 0 R 7 0 R] >>";
const PAGE: &str = "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Resources << >> /Annots";
const TEXT: &str = "/Subtype /Widget /FT /Tx /T (Notes) /Rect [0 0 9 9] /P 3 0 R /F 4";

type Objects<'a> = &'a [(u32, &'a str)];

fn filled(field: &str) -> Change {
    let field = field.to_owned();
    Change::FieldFilled { field }
}

fn redrawn(field: &str) -> Change {
    let field = field.to_owned();
    Change::FieldAppearanceChanged { field }
}

fn added(field: &str) -> Change {
    let field = field.to_owned();
    Change::FieldAdded { field }
}

pub fn unrecognized(path: &str) -> Change {
    let path = path.split('/').map(str::to_owned).collect();
    Change::Unrecognized { path }
}

pub fn drawing(text: &str) -> String {
    let data = format!("({text}) Tj");
    format!("<< /Type /XObject /Length {} >>\nstream\n{data}\nendstream", data.len())
}

/// The changes from one state of the fields to another, both after a signature. The form is 6.
fn between(before: Objects<'_>, after: Objects<'_>) -> Vec<Change> {
    let pdf = update(signed_with(&[]), &[&[(6, FORM)], before].concat());
    last(update(pdf, after))
}

/// The changes of a revision that gives other entries to the text field `Notes`, drawn by 8.
fn notes(before: &str, after: &str) -> Vec<Change> {
    let page = format!("{PAGE} [7 0 R] >>");
    let field = |more: &str| format!("<< {TEXT} /AP << /N 8 0 R >> {more} >>");
    let (empty, one) = (drawing(""), drawing("One"));
    between(
        &[(3, &page), (7, &field(before)), (8, &empty)],
        &[(7, &field(after)), (8, &one)],
    )
}

#[test]
fn a_field_filled_in_modified_or_emptied_is_one_change_with_its_appearance() {
    assert_eq!(notes("", "/V (One)"), [filled("Notes")]);
    assert_eq!(notes("/V (One)", "/V (Two)"), [filled("Notes")]);
    assert_eq!(notes("/V (One)", ""), [filled("Notes")]);
    let rest = "/V (Two) /RV (Two) /DA (/Helv 9 Tf) /MK << >> /M (D:2026)";
    assert_eq!(notes("/V (One)", rest), [filled("Notes")]);
}

#[test]
fn a_value_that_is_an_object_is_compared_by_what_it_holds() {
    let long = |text: &str| format!("<< /Length {} >>\nstream\n{text}\nendstream", text.len());
    let field = |value: u32| format!("<< /FT /Tx /T (Notes) /V {value} 0 R >>");
    let (one, two) = (long("One"), long("Two"));
    let before = [(7, &*field(8)), (8, &*one)];
    assert_eq!(between(&before, &[(8, &two)]), [filled("Notes")]);
    assert_eq!(between(&before, &[(7, &field(9)), (9, &one)]), []);
}

#[test]
fn what_filling_in_does_not_change_is_still_a_change_of_its_own() {
    let with = |path: &str| [filled("Notes"), unrecognized(path)];
    assert_eq!(notes("", "/V (One) /TU (Pay)"), with("AcroForm/Fields/1/TU"));
    let field = |more: &str| format!("<< /FT /Tx /T (Notes) {more} >>");
    // What moves it, resizes it or hides it.
    for (before, after) in [("/Rect [0 0 9 9]", "/Rect [0 0 90 90]"), ("/F 4", "/F 2")] {
        let changes = |value: &str| between(&[(7, &field(before))], &[(7, &field(&format!("{after} {value}")))]);
        assert_eq!(changes("/V (One)"), [filled("Notes"), redrawn("Notes")]);
        assert_eq!(changes(""), [redrawn("Notes")]);
    }
    let page = format!("{PAGE} [8 0 R] >>");
    let more = between(
        &[(7, &field(""))],
        &[(3, &page), (7, &field("/V (One) /Kids [8 0 R]")), (8, "<< /Subtype /Widget /Parent 7 0 R >>")],
    );
    assert_eq!(more[0], filled("Notes"));
    assert!(more.contains(&unrecognized("AcroForm/Fields/1/Kids")), "{more:?}");
}

#[test]
fn a_field_with_its_widgets_apart_is_one_change() {
    let field = |value: &str| format!("<< /FT /Btn /T (Choice) /Kids [8 0 R 9 0 R] {value} >>");
    let widget = |state: &str| format!("<< /Subtype /Widget /Parent 7 0 R /AS /{state} >>");
    let page = format!("{PAGE} [8 0 R 9 0 R] >>");
    let (on, off) = (widget("On"), widget("Off"));
    let before = [(3, &*page), (7, &*field("/V /Off")), (8, &*off), (9, &*off)];
    let after = [(7, &*field("/V /On")), (8, &*on), (9, &*on)];
    assert_eq!(between(&before, &after), [filled("Choice")]);
    assert_eq!(between(&before, &after[1..]), [redrawn("Choice")]);
}

/// A group `Group` with these entries, whose fields `One` and `Two` have these ones.
fn group(entries: &str, one: &str, two: &str) -> [(u32, String); 3] {
    let kid = |name, more| format!("<< /Parent 7 0 R /T ({name}) {more} >>");
    [
        (7, format!("<< /T (Group) /FT /Tx /Kids [8 0 R 9 0 R] {entries} >>")),
        (8, kid("One", one)),
        (9, kid("Two", two)),
    ]
}

fn groups(before: &[(u32, String); 3], after: &[(u32, String); 3]) -> Vec<Change> {
    let [before, after] = [before, after].map(|of| of.each_ref().map(|(n, body)| (*n, &**body)));
    between(&before, &after)
}

#[test]
fn an_inherited_value_is_of_the_fields_it_reaches() {
    let (one, two) = (filled("Group.One"), filled("Group.Two"));
    let both = [one.clone(), two.clone()];
    assert_eq!(groups(&group("/V (A)", "", ""), &group("/V (B)", "", "")), both);
    assert_eq!(groups(&group("/V (A)", "", "/V (C)"), &group("/V (B)", "", "/V (C)")), std::slice::from_ref(&one));
    // It moves to one of them and the other one loses it.
    assert_eq!(groups(&group("/V (A)", "", ""), &group("", "/V (A)", "")), [two]);
    assert_eq!(groups(&group("/V (A)", "", ""), &group("/V (A)", "/V (B)", "")), [one]);
    // It reaches none.
    let none = groups(&group("/V (A)", "/V (C)", "/V (C)"), &group("/V (B)", "/V (C)", "/V (C)"));
    assert_eq!(none, [unrecognized("AcroForm/Fields/1/V")]);
}

#[test]
fn a_value_that_a_signature_field_inherits_too_is_not_hidden() {
    let changes = groups(&group("/V (A)", "", ""), &group("/V (B)", "", ""));
    assert_eq!(changes.len(), 2);
    let signed = |n: u32| group(&format!("/V {n} 0 R"), "", "/FT /Sig");
    let before = signed(5);
    let after = signed(10);
    let [before, mut after] = [&before, &after].map(|of| {
        of.iter().map(|(n, body)| (*n, body.as_str())).collect::<Vec<_>>()
    });
    after.push((10, "<< /SubFilter /ETSI.CAdES.detached /Contents <3001> >>"));
    let changes = between(&before, &after);
    let altered = Change::SignatureAltered { field: "Group.Two".to_owned() };
    assert_eq!(changes, [altered, filled("Group.One")]);
}

#[test]
fn a_new_appearance_with_the_same_value_is_a_change_of_its_own() {
    assert_eq!(notes("/V (Two)", "/V (Two)"), [redrawn("Notes")]);
    let field = |more: &str| format!("<< {TEXT} {more} >>");
    for (before, after) in [
        ("", "/AP << /N 8 0 R >>"),
        ("/AS /On", "/AS /Off"),
        ("/MK << /BG [1] >>", "/MK << /BG [0] >>"),
        ("/DA (/Helv 9 Tf)", "/DA (/Helv 0 Tf)"),
        ("", "/Q 2"),
        ("", "/BS << /W 3 >>"),
        ("", "/Border [0 0 3]"),
    ] {
        let (before, after) = (field(before), field(after));
        let changes = between(&[(7, &before)], &[(7, &after), (8, &drawing("One"))]);
        assert_eq!(changes, [redrawn("Notes")], "{after}");
    }
    let inherited = |da: &str| group(&format!("/DA (/Helv {da} Tf)"), "", "/DA (/Helv 9 Tf)");
    assert_eq!(groups(&inherited("8"), &inherited("0")), [redrawn("Group.One")]);
    let style = "/DA (/Helv 9 Tf)";
    assert_eq!(groups(&group(style, "", ""), &group(style, style, "")), []);
}

#[test]
fn an_empty_signature_field_that_is_redrawn_is_told_and_a_signed_one_is_not() {
    let field = |more: &str| format!("<< /FT /Sig /T (Other) {more} >>");
    let changes = between(&[(7, &field("/AS /On"))], &[(7, &field("/AS /Off"))]);
    assert_eq!(changes, [redrawn("Other")]);
    let signed = |state| field(&format!("/V 5 0 R /AS /{state}"));
    let changes = between(&[(7, &signed("On"))], &[(7, &signed("Off"))]);
    let altered = Change::SignatureAltered { field: "Other".to_owned() };
    assert_eq!(changes, [altered]);
    // What signing does not change in it.
    let sign = [(7, &*field("/V 8 0 R /BS << /W 3 >>")), (8, "<< /SubFilter /ETSI.CAdES.detached /Contents <3001> >>")];
    let changes = between(&[(7, &field(""))], &sign);
    let (field_name, new_field) = ("Other".to_owned(), false);
    let signature = Change::SignatureAdded { field: field_name, new_field };
    assert_eq!(changes, [signature, unrecognized("AcroForm/Fields/1/BS")]);
    // Its /FT may be an object, and it has no value to fill in but a signature.
    let kind = "/T (Other) /FT 8 0 R";
    let (before, after) = (format!("<< {kind} >>"), format!("<< {kind} /V 5 0 R >>"));
    let changes = between(&[(7, &before), (8, "/Sig")], &[(7, &after)]);
    assert_eq!(changes, [unrecognized("AcroForm/Fields/1/V")]);
    let changes = between(&[(7, &field(""))], &[(7, &field("/RV (Two)"))]);
    assert_eq!(changes, [unrecognized("AcroForm/Fields/1/RV")]);
}

#[test]
fn the_date_of_a_widget_comes_only_with_its_appearance() {
    let field = |more: &str| format!("<< {TEXT} {more} >>");
    let changes = |more: &str| between(&[(7, &field(""))], &[(7, &field(more))]);
    assert_eq!(changes("/M (D:2026) /AS /On"), [redrawn("Notes")]);
    assert_eq!(changes("/M (D:2026)"), [unrecognized("AcroForm/Fields/1/M")]);
}

#[test]
fn a_font_of_the_form_that_redraws_a_field_is_not_only_a_resource() {
    let font = |name: &str| format!("<< /Type /Font /BaseFont /{name} >>");
    let form = "<< /Fields [4 0 R 7 0 R 10 0 R] /DR << /Font << /Helv 9 0 R >> >> >>";
    let page = format!("{PAGE} [7 0 R 10 0 R] >>");
    let drawn = "<< /Resources << /Font << /Helv 9 0 R >> >> /Length 0 >>\nstream\n\nendstream";
    let text = format!("<< {TEXT} /AP << /N 8 0 R >> >>");
    let other = |value: &str| format!("<< /FT /Tx /T (Other) {value} >>");
    let changes = between(
        &[(3, &page), (6, form), (7, &text), (8, drawn), (9, &font("Helvetica")), (10, &other(""))],
        &[(9, &font("Symbol")), (10, &other("/V (One)"))],
    );
    assert_eq!(changes, [filled("Other"), redrawn("Notes")]);
}

#[test]
fn fields_and_annotations_of_one_revision_are_told_apart() {
    let page = |more: &str| format!("{PAGE} [7 0 R {more}] >>");
    let field = |more: &str| format!("<< {TEXT} {more} >>");
    let note = "<< /Subtype /FreeText /Rect [0 0 9 9] >>";
    let changes = between(
        &[(3, &page("")), (7, &field(""))],
        &[
            (3, &page("8 0 R 9 0 R")),
            (6, "<< /Fields [4 0 R 7 0 R 9 0 R] >>"),
            (7, &field("/V (One)")),
            (8, note),
            (9, &field("").replace("Notes", "Extra")),
        ],
    );
    assert_eq!(changes, [filled("Notes"), added("Extra"), Change::AnnotationAdded { page: 1 }]);
}

#[test]
fn a_new_field_is_one_change_with_its_value_and_its_widget() {
    let page = format!("{PAGE} [7 0 R] >>");
    let field = format!("<< {TEXT} /V (One) /AP << /N 8 0 R >> >>");
    let objects = [(3, &*page), (6, FORM), (7, &*field), (8, &*drawing("One"))];
    assert_eq!(last(update(signed_with(&[]), &objects)), [added("Notes")]);

    let page = format!("{PAGE} [9 0 R] >>");
    let objects = [
        (3, &*page),
        (6, FORM),
        (7, "<< /T (Group) /Kids [8 0 R 10 0 R] >>"),
        (8, "<< /T (One) /Parent 7 0 R /FT /Tx /Kids [9 0 R] >>"),
        (9, "<< /Subtype /Widget /Parent 8 0 R >>"),
        (10, "<< /T (Two) /Parent 7 0 R /FT /Btn >>"),
    ];
    let both = [added("Group.One"), added("Group.Two")];
    assert_eq!(last(update(signed_with(&[]), &objects)), both);
}

#[test]
fn a_field_with_the_name_of_another_one_or_removed_is_unrecognized() {
    let field = "<< /FT /Tx /T (Notes) >>";
    let form = [(6, "<< /Fields [4 0 R 7 0 R 8 0 R] >>")];
    let again = between(&[(7, field)], &[&form[..], &[(8, field)]].concat());
    assert_eq!(again, [unrecognized("AcroForm/Fields/2")]);
    let of_the_signature = field.replace("Notes", "Approval");
    let again = between(&[(7, field)], &[&form[..], &[(8, &of_the_signature)]].concat());
    assert_eq!(again, [unrecognized("AcroForm/Fields/2")]);
    let removed = between(&[(7, field)], &[(6, "<< /Fields [4 0 R] >>")]);
    assert_eq!(removed, [unrecognized("AcroForm/Fields/1")]);
}

#[test]
fn a_field_that_becomes_a_signature_field_or_stops_being_one_is_not_filled_in() {
    let field = |kind: &str| format!("<< /T (Notes) /FT /{kind} /V 5 0 R >>");
    let (text, signature) = (field("Tx"), field("Sig"));
    let kind = [unrecognized("AcroForm/Fields/1/FT")];
    assert_eq!(between(&[(7, &text)], &[(7, &signature)]), kind);
    let emptied = between(&[(7, &signature)], &[(7, "<< /T (Notes) /FT /Tx >>")]);
    let value = unrecognized("AcroForm/Fields/1/V");
    let gone = Change::SignatureRemoved { field: "Notes".to_owned() };
    assert_eq!(emptied, [gone.clone(), kind[0].clone(), value.clone()]);
    let empty = "<< /T (Notes) /FT /Sig >>";
    let filled = between(&[(7, empty)], &[(7, "<< /T (Notes) /FT /Tx /V (One) >>")]);
    assert_eq!(filled, [kind[0].clone(), value.clone()]);
    let removed = between(&[(7, &signature)], &[(7, "<< /T (Notes) /FT /Sig /AS /On >>")]);
    assert_eq!(removed, [gone]);
}

#[test]
fn form_resources_and_the_structure_tree_come_with_a_field_too() {
    let field = |more: &str| format!("<< {TEXT} {more} >>");
    let form = "<< /Fields [4 0 R 7 0 R] /DA (/Helv 0 Tf) >>";
    let catalog = "<< /Type /Catalog /Pages 2 0 R /AcroForm 6 0 R /StructTreeRoot << /K [] >> >>";
    let brought = [Change::FormResources, Change::StructureTree];
    let common = [(1, catalog), (6, form)];
    for (after, change) in [("/V (One)", filled("Notes")), ("/AS /On", redrawn("Notes"))] {
        let after = field(after);
        let changes = between(&[(7, &field(""))], &[&common[..], &[(7, &after)]].concat());
        assert_eq!(changes, [&[change][..], &brought].concat());
    }
    let new = last(update(signed_with(&[]), &[&common[..], &[(7, &field(""))]].concat()));
    assert_eq!(new, [&[added("Notes")][..], &brought].concat());
}

#[test]
fn xfa_data_is_unrecognized_even_when_a_field_is_filled_in() {
    let form = "<< /Fields [4 0 R 7 0 R] /XFA 8 0 R >>";
    let data = |value: &str| drawing(value);
    let field = |more: &str| format!("<< /FT /Tx /T (Notes) {more} >>");
    let changes = between(
        &[(6, form), (7, &field("")), (8, &data("One"))],
        &[(7, &field("/V (Two)")), (8, &data("Two"))],
    );
    assert_eq!(changes, [filled("Notes"), unrecognized("AcroForm/XFA")]);
}
