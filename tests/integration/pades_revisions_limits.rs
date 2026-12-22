//! `Document::revisions_after_signing` over cyclic, shared and huge objects.

use crate::common;
use crate::pades_revisions::{CATALOG, FORM, PAGE, ROOT, SIGNATURE, SIGNED, changed, extra, listed, update, with_extra};

use common::pdf::PdfBuilder;
use rades::pades::{Document, PdfError};

#[test]
fn cyclic_and_shared_objects_end() {
    // Refers to itself and doubles at each level, and the same for the other numbers.
    let double = |first: u32| {
        let link = |n: u32| (n, format!("<< /A {0} 0 R /B {0} 0 R /Up {first} 0 R >>", n + 1));
        let mut objects: Vec<_> = (first..first + 60).map(link).collect();
        objects.push((first + 60, "<< /End 1 >>".to_owned()));
        objects
    };
    let (one, other) = (double(100), double(200));
    let refs = |objects: &[(u32, String)]| {
        let pairs = objects.iter().map(|(n, body)| (*n, body.clone()));
        pairs.collect::<Vec<_>>()
    };
    let add = |mut pdf: PdfBuilder, objects: Vec<(u32, String)>| {
        for (number, body) in objects {
            pdf = pdf.object(number, &body);
        }
        pdf
    };
    let pdf = add(PdfBuilder::new("1.7"), refs(&one));
    let catalog = CATALOG.replace(">>", "/Extra 100 0 R >>");
    let pages = "<< /Type /Pages /Kids [3 0 R] /Count 1 >>";
    let form = [(1, catalog.as_str()), (2, pages), (3, PAGE), (4, SIGNED), (5, SIGNATURE), (6, FORM)];
    let pdf = update(pdf, &form);
    let mut changed_end = refs(&other);
    let moved = CATALOG.replace(">>", "/Extra 200 0 R >>");
    let same = update(add(pdf.clone(), refs(&other)), &[(1, &moved)]);
    assert_eq!(changed(same), [""; 0]);
    changed_end[60].1 = "<< /End 2 >>".to_owned();
    let differs = update(add(pdf, changed_end), &[(1, &moved)]);
    let path = format!("Extra/{}End", "A/".repeat(60));
    assert_eq!(changed(differs), [path]);
}

#[test]
fn a_cycle_met_by_reference_in_one_revision_and_not_in_the_other_ends() {
    let before = [(7, "<< /K <</K 7 0 R >> >>")];
    let after = [(7, "<< /K 8 0 R >>"), (8, "<< /K << /K 8 0 R >> >>")];
    let revisions = Document::open(&update(with_extra(&before), &after).build())
        .unwrap()
        .revisions_after_signing();
    let limit = PdfError::Limit("the nesting of objects");
    assert_eq!(revisions[0].changes(), Err(&limit));
}

#[test]
fn a_long_list_of_objects_is_followed_to_its_end() {
    let mut pdf = with_extra(&[]);
    for number in 7..3_000 {
        pdf = pdf.object(number, &format!("<< /Next {} 0 R >>", number + 1));
    }
    let pdf = update(pdf, &[(3_000, "1")]);
    let paths = listed(&update(pdf, &[(3_000, "2")]).build()).pop().unwrap().1;
    assert_eq!(paths, [format!("Extra{}", "/Next".repeat(2_993))]);
}

#[test]
fn many_long_paths_are_not_listed_without_limit() {
    let key = "K".repeat(40);
    let list = |mut pdf: PdfBuilder, value: u32| {
        for number in 7..1_500 {
            pdf = pdf.object(number, &format!("<< /N {value} /{key} {} 0 R >>", number + 1));
        }
        pdf
    };
    let pdf = list(with_extra(&[]), 1).table(ROOT);
    let bytes = list(pdf, 2).table(ROOT).build();
    let revisions = Document::open(&bytes).unwrap().revisions_after_signing();
    let limit = PdfError::Limit("the bytes read from objects");
    assert_eq!(revisions[1].changes(), Err(&limit));
}

#[test]
fn values_as_nested_as_a_pdf_may_have_are_compared() {
    let nested = |value: u32| format!("{}{value}{}", "[".repeat(64), "]".repeat(64));
    let path = format!("Extra{}", "/0".repeat(64));
    assert_eq!(extra(&nested(1), &nested(2)), [path]);
}

#[test]
fn all_the_revisions_share_one_memory_budget() {
    let long = format!("({})", "A".repeat(6 << 20));
    let mut pdf = with_extra(&[(7, &long)]);
    for _ in 0..8 {
        pdf = update(pdf, &[(8, "1")]);
    }
    let bytes = pdf.build();
    let revisions = Document::open(&bytes).unwrap().revisions_after_signing();
    assert_eq!(revisions.len(), 8);
    assert_eq!(revisions[0].changes(), Ok(&[][..]));
    let limit = PdfError::Limit("the bytes read from objects");
    assert_eq!(revisions[7].changes(), Err(&limit));
}

