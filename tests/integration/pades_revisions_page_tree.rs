//! Which page each one was, and what the page tree may hold.

use crate::pades_revisions::ROOT;
use crate::pades_revisions_pages::{
    Objects, add, added, after, altered, numbered, page, removed, stream, three, tree, unrecognized,
};

use rades::pades::{Change, Document, PdfError};

use crate::common::pdf::PdfBuilder;

/// The changes when two pages with these entries, which each number makes its own, are under other
/// numbers and in the other order.
fn exchanged(entries: impl Fn(u32) -> [String; 2]) -> Vec<Change> {
    let pages = |numbers: [u32; 2], bodies: [String; 2]| -> Objects {
        let bodies = bodies.map(|entries| page(2, &entries));
        numbers.into_iter().zip(bodies).chain([tree(&numbers)]).collect()
    };
    let [one, two] = entries(150);
    let pdf = add(three(""), &pages([100, 101], [one, two])).table(ROOT);
    let [one, two] = entries(250);
    after(pdf, &pages([200, 201], [two, one]))
}

#[test]
fn pages_that_exchange_their_places_are_told_apart_by_any_kind_of_value() {
    let resources = |value: &str| format!("/Resources << /Properties << /P {value} >> >>");
    for (one, two) in [
        ("[1 2]", "[2 1]"),
        ("/One", "/Two"),
        ("(One)", "(Two)"),
        ("true", "false"),
        ("1", "2"),
    ] {
        let found = exchanged(|_| [resources(one), resources(two)]);
        assert_eq!(found, [removed(1), added(0)], "{one} and {two}");
    }
}

#[test]
fn pages_that_exchange_their_places_are_told_apart_by_the_entries_of_their_images() {
    let image = |number, width: &str| (number, stream(&format!("/Subtype /Image /Width {width}"), "1"));
    let shown = |number| page(2, &format!("/Resources << /XObject << /I {number} 0 R >> >>"));
    let scans = |numbers: [u32; 2], widths: [&str; 2]| -> Objects {
        let [one, two] = numbers;
        let images = [image(one + 50, widths[0]), image(two + 50, widths[1])];
        let pages = [(one, shown(one + 50)), (two, shown(two + 50)), tree(&numbers)];
        pages.into_iter().chain(images).collect()
    };
    let pdf = add(three(""), &scans([100, 101], ["8", "9"])).table(ROOT);
    let found = after(pdf, &scans([200, 201], ["9", "8"]));
    assert_eq!(found, [removed(1), added(0)]);
}

#[test]
fn a_page_that_gains_only_a_reference_to_nothing_is_found_in_another_place() {
    let entries = |more: &str| {
        let shown = |text: &str| format!("/Resources << /Properties << /P ({text}) {more} >> >>");
        [shown("one"), shown("two")]
    };
    let found = exchanged(|from| entries(if from == 150 { "" } else { "/Q 99 0 R" }));
    assert_eq!(found, [removed(1), added(0)]);
}

#[test]
fn pages_whose_resources_lead_to_themselves_are_paired() {
    for body in ["[250 0 R]", "<< /Self 250 0 R >>"] {
        let looped = |numbers: [u32; 2], at: u32| -> Objects {
            let shown = |text| format!("/Resources << /Properties << /P {at} 0 R /Q ({text}) >> >>");
            let texts = if at == 150 { ["one", "two"] } else { ["two", "one"] };
            let pages = numbers.into_iter().zip(texts.map(|text| page(2, &shown(text))));
            let itself = (at, body.replace("250", &at.to_string()));
            pages.chain([tree(&numbers), itself]).collect()
        };
        let pdf = add(three(""), &looped([100, 101], 150)).table(ROOT);
        let found = after(pdf, &looped([200, 201], 250));
        assert_eq!(found, [removed(1), added(0)], "{body}");
    }
}

#[test]
fn a_page_altered_after_a_new_one_is_known_by_its_object() {
    let mut objects = numbered(103, "four");
    objects.push(tree(&[103, 100, 101, 102]));
    objects.push((110, stream("", "other")));
    assert_eq!(after(three(""), &objects), [added(0), altered(1)]);
}

#[test]
fn what_takes_the_place_of_a_page_that_is_gone_is_not_silent() {
    let pdf = three("/Extra [100 0 R /Fit]");
    let taken = [tree(&[101, 102]), (100, "<< /S /JavaScript >>".to_owned())];
    let found = after(pdf, &taken);
    assert_eq!(found[0], removed(0));
    let inside = |change: &Change| {
        matches!(change, Change::Unrecognized { path } if path.starts_with(&["Extra".to_owned(), "0".to_owned()]))
    };
    assert!(found[1..].iter().any(inside), "{found:?}");
}

#[test]
fn a_resource_that_leads_to_a_copy_of_a_page_alters_its_page() {
    let image = |page: u32| (121, stream(&format!("/Subtype /Image /To {page} 0 R"), "image"));
    let pdf = add(three(""), &[image(100)]).table(ROOT);
    let copy = (50, numbered(100, "one").remove(0).1);
    assert_eq!(after(pdf, &[image(50), copy]), [altered(1)]);
}

#[test]
fn a_page_that_is_a_stream_is_unrecognized() {
    let shown = |turned: u32| {
        let entries = format!("/Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Rotate {turned}");
        (101, stream(&entries, "data"))
    };
    let pdf = add(three(""), &[shown(0)]).table(ROOT);
    assert_eq!(after(pdf, &[shown(90)]), [unrecognized("Pages/Kids/1/Rotate")]);
}

/// A signed PDF whose only page is under this many nodes, and the changes when it is turned.
fn turned_under(nodes: u32) -> Result<Vec<Change>, PdfError> {
    let mut objects: Objects = (1..nodes)
        .map(|level| {
            let parent = if level == 1 { 2 } else { 199 + level };
            let kid = if level == nodes - 1 { 100 } else { 201 + level };
            let node = format!("<< /Type /Pages /Parent {parent} 0 R /Kids [{kid} 0 R] /Count 1 >>");
            (200 + level, node)
        })
        .collect();
    objects.push(tree(&[201]));
    let leaf = |turned: &str| (100, page(199 + nodes, turned));
    objects.push(leaf(""));
    let pdf: PdfBuilder = add(three(""), &objects).table(ROOT);
    let bytes = add(pdf, &[leaf("/Rotate 90")]).table(ROOT).build();
    let revisions = Document::open(&bytes).unwrap().revisions_after_signing();
    let changes = revisions.last().unwrap().changes();
    changes.map(<[Change]>::to_vec).map_err(Clone::clone)
}

#[test]
fn a_page_tree_is_followed_as_deep_as_the_limit() {
    assert_eq!(turned_under(64), Ok(vec![altered(0)]));
    assert_eq!(turned_under(65), Err(PdfError::Limit("the nesting of pages")));
}
