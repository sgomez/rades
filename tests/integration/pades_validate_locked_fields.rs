//! Which fields a change that names none is in, for the locks.

use crate::pades_revisions::update;
use crate::pades_revisions_fields::unrecognized;
use crate::pades_validate_changes::NotAllowed;
use crate::pades_validate_locks::{FIELDS, PAGE, lock, of_approval, signed};

use rades::validation::ChangeRule;

fn include(field: &str) -> String {
    lock(&format!("/Action /Include /Fields [({field})]"))
}

fn has_lock(found: &[NotAllowed], revision: usize) -> bool {
    let mut found = found.iter();
    found.any(|(at, _, rule)| *at == revision && *rule == ChangeRule::Lock)
}

#[test]
fn an_unrecognized_change_in_a_group_is_of_the_group() {
    let group = (7, "<< /T (Form) /TU (Pay) /Kids [8 0 R] >>");
    let change = unrecognized("AcroForm/Fields/2/TU");
    let general = (0, change.clone(), ChangeRule::General);
    let found = of_approval(signed(&include("Form"), ""), &[group]);
    assert_eq!(found, [general.clone(), (0, change, ChangeRule::Lock)]);
    let found = of_approval(signed(&include("Form.Name"), ""), &[group]);
    assert_eq!(found, [general]);
}

#[test]
fn a_locked_field_that_is_gone_is_held_against_the_changes_in_the_fields_only() {
    let fields = FIELDS.replace("6 0 R ", "");
    let catalog = "<< /Type /Catalog /Pages 2 0 R /AcroForm 10 0 R /Extra 1 >>";
    let found = of_approval(signed(&include("Notes"), ""), &[(1, catalog), (10, &fields)]);
    assert!(has_lock(&found, 0), "{found:?}");
    let extra = unrecognized("Extra");
    let rules = found.iter().filter(|(_, change, _)| *change == extra);
    let rules: Vec<_> = rules.map(|(.., rule)| *rule).collect();
    assert_eq!(rules, [ChangeRule::General]);
}

#[test]
fn the_fields_that_are_gone_are_those_of_each_revision() {
    let without_review = FIELDS.replace(" 9 0 R", "");
    let without_both = without_review.replace("6 0 R ", "");
    let pdf = update(signed(&include("Notes"), ""), &[(10, &without_review)]);
    let found = of_approval(pdf, &[(10, &without_both)]);
    assert!(!has_lock(&found, 0), "{found:?}");
    assert!(has_lock(&found, 1), "{found:?}");
}

#[test]
fn a_change_in_a_page_is_not_of_the_fields_that_name_the_page() {
    let page = |annotations: &str| PAGE.replace(">> >>", &format!(">> /Annots [{annotations}] >>"));
    let widget = "/Subtype /Widget /FT /Tx /Rect [0 0 9 9] /P 3 0 R";
    let notes = format!("<< {widget} /T (Notes) >>");
    let name = format!("<< {widget} /T (Name) /Parent 7 0 R >>");
    let (both, one) = (page("6 0 R 8 0 R"), page("6 0 R"));
    for (field, reached) in [("Notes", false), ("Form.Name", true)] {
        let shown = [(3, &*both), (6, &*notes), (8, &*name)];
        let pdf = update(signed(&include(field), ""), &shown);
        let found = of_approval(pdf, &[(3, &one)]);
        assert!(found.iter().any(|(at, ..)| *at == 1), "{found:?}");
        assert_eq!(has_lock(&found, 1), reached, "{field}: {found:?}");
    }
}
