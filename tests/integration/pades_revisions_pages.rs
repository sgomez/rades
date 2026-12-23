//! Pages that a revision adds, removes or alters, as changes.

use crate::pades_revisions::{FORM, ROOT, SIGNATURE, SIGNED, last, update};

use rades::pades::{Change, Document};

use crate::common::pdf::PdfBuilder;

const CATALOG: &str = "<< /Type /Catalog /Pages 2 0 R /AcroForm 6 0 R >>";
const FONT: &str = "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>";

pub type Objects = Vec<(u32, String)>;

/// The page at this index was added.
pub fn added(page: usize) -> Change {
    Change::PageAdded { page: page + 1 }
}

pub fn removed(page: usize) -> Change {
    Change::PageRemoved { page: page + 1 }
}

pub fn altered(page: usize) -> Change {
    Change::PageAltered { page: page + 1 }
}

pub fn unrecognized(path: &str) -> Change {
    let path = path.split('/').map(str::to_owned).collect();
    Change::Unrecognized { path }
}

pub fn stream(entries: &str, data: &str) -> String {
    let length = data.len();
    format!("<< {entries} /Length {length} >>\nstream\n{data}\nendstream")
}

/// The page tree 2 with these pages.
pub fn tree(pages: &[u32]) -> (u32, String) {
    let kids: Vec<_> = pages.iter().map(|page| format!("{page} 0 R")).collect();
    let kids = kids.join(" ");
    (2, format!("<< /Type /Pages /Kids [{kids}] /Count {} >>", pages.len()))
}

/// A page with these entries under `parent`.
pub fn page(parent: u32, more: &str) -> String {
    format!("<< /Type /Page /Parent {parent} 0 R /MediaBox [0 0 200 200] {more} >>")
}

/// The page `number`, whose content, object `number + 10`, shows `text`, and whose resources have
/// the image `number + 20`.
pub fn numbered(number: u32, text: &str) -> Objects {
    let (content, image) = (number + 10, number + 20);
    let entries = format!(
        "/Contents {content} 0 R /Resources << /Font << /F 9 0 R >> /XObject << /I {image} 0 R >> >>"
    );
    vec![
        (number, page(2, &entries)),
        (content, stream("", &format!("BT ({text}) Tj ET /I Do"))),
        (image, stream("/Subtype /Image /Width 1", &format!("image of {text}"))),
    ]
}

pub fn add(pdf: PdfBuilder, objects: &[(u32, String)]) -> PdfBuilder {
    let put = |pdf: PdfBuilder, (number, body): &(u32, String)| pdf.object(*number, body);
    objects.iter().fold(pdf, put)
}

/// A signed PDF with these entries in its catalog and the pages 100, 101 and 102.
pub fn three(more: &str) -> PdfBuilder {
    let catalog = CATALOG.replace(">>", &format!("{more} >>"));
    let fixed = [(1, catalog.as_str()), (4, SIGNED), (5, SIGNATURE), (6, FORM), (9, FONT)];
    let fixed = fixed.map(|(number, body)| (number, body.to_owned()));
    let mut pdf = add(PdfBuilder::new("1.7"), &fixed);
    for (number, text) in [(100, "one"), (101, "two"), (102, "three")] {
        pdf = add(pdf, &numbered(number, text));
    }
    add(pdf, &[tree(&[100, 101, 102])]).table(ROOT)
}

pub fn after(pdf: PdfBuilder, objects: &[(u32, String)]) -> Vec<Change> {
    last(add(pdf, objects).table(ROOT))
}

/// The changes when the page 101 gets these entries.
fn second_page(entries: &str) -> Vec<Change> {
    let body = numbered(101, "two").remove(0).1;
    let from = "/MediaBox [0 0 200 200]";
    assert!(body.contains(from));
    after(three(""), &[(101, body.replace(from, entries))])
}

#[test]
fn a_page_added_anywhere_is_one_change_with_its_number() {
    let mut new = numbered(103, "four");
    new.push((0, String::new()));
    for (at, pages) in [[103, 100, 101, 102], [100, 103, 101, 102], [100, 101, 102, 103]]
        .iter()
        .zip([0, 1, 3])
        .map(|(pages, at)| (at, pages))
    {
        *new.last_mut().unwrap() = tree(pages);
        assert_eq!(after(three(""), &new), [added(at)], "{pages:?}");
    }
}

#[test]
fn a_page_removed_has_the_number_that_it_had() {
    for (at, pages) in [(0, [101, 102]), (1, [100, 102]), (2, [100, 101])] {
        assert_eq!(after(three(""), &[tree(&pages)]), [removed(at)]);
    }
    let gone = after(three(""), &[tree(&[101])]);
    assert_eq!(gone, [removed(0), removed(2)]);
}

#[test]
fn a_page_with_other_content_resources_boxes_or_rotation_is_altered() {
    let media = "/MediaBox [0 0 200 200]";
    for entries in [
        "/MediaBox [0 0 200 300]".to_owned(),
        format!("{media} /CropBox [0 0 100 100]"),
        format!("{media} /BleedBox [0 0 100 100]"),
        format!("{media} /TrimBox [0 0 100 100]"),
        format!("{media} /ArtBox [0 0 100 100]"),
        format!("{media} /Rotate 90"),
        format!("{media} /UserUnit 2"),
        format!("{media} /Group << /S /Transparency >>"),
    ] {
        assert_eq!(second_page(&entries), [altered(1)], "{entries}");
    }
    assert_eq!(second_page("/MediaBox [0.0 0 200.00 +200]"), []);

    let content = stream("", "BT (TWO) Tj ET");
    assert_eq!(after(three(""), &[(111, content)]), [altered(1)]);
    let mut without = numbered(101, "two");
    without.truncate(1);
    without[0].1 = without[0].1.replace("/Font << /F 9 0 R >>", "");
    assert_eq!(after(three(""), &without), [altered(1)]);
}

#[test]
fn an_image_swapped_alters_each_page_that_shows_it() {
    let swapped = |number| (number, stream("/Subtype /Image /Width 1", "another"));
    assert_eq!(after(three(""), &[swapped(122)]), [altered(2)]);
    // The font that all of them share.
    let font = FONT.replace("Helvetica", "Courier");
    assert_eq!(after(three(""), &[(9, font)]), [altered(0), altered(1), altered(2)]);
}

#[test]
fn what_a_page_inherits_counts_as_its_own() {
    let node = |number, kids: &str, count, more: &str| {
        let parent = if number == 2 { "" } else { "/Parent 2 0 R" };
        (number, format!("<< /Type /Pages {parent} /Kids [{kids}] /Count {count} {more} >>"))
    };
    let under = |parent: u32, text: &str| {
        format!("<< /Type /Page /Parent {parent} 0 R /Contents {text} 0 R >>")
    };
    let resources = "/Resources << /Font << /F 9 0 R >> >> /MediaBox [0 0 200 200]";
    let pdf = add(
        three(""),
        &[
            node(2, "50 0 R 51 0 R", 3, resources),
            node(50, "100 0 R 101 0 R", 2, ""),
            node(51, "102 0 R", 1, ""),
            (100, under(50, "110")),
            (101, under(50, "111")),
            (102, under(51, "112")),
        ],
    )
    .table(ROOT);
    for more in ["/Rotate 90", "/CropBox [0 0 9 9]", "/MediaBox [0 0 9 9]", "/Resources << >>"] {
        let changed = [node(50, "100 0 R 101 0 R", 2, more)];
        assert_eq!(after(pdf.clone(), &changed), [altered(0), altered(1)], "{more}");
    }

    // Each page with its own, in a flat tree.
    let own = |number: u32| {
        let entries = format!("{resources} /Contents {} 0 R", number + 10);
        (number, page(2, &entries).replacen("/MediaBox [0 0 200 200]", "", 1))
    };
    let flat = [tree(&[100, 101, 102]), own(100), own(101), own(102)];
    assert_eq!(after(pdf, &flat), []);
}

#[test]
fn the_same_pages_under_other_numbers_are_no_change_and_hide_none() {
    let renumbered = |more: &[(u32, u32, &str)]| {
        let mut objects = vec![(1, CATALOG.replace("2 0 R", "202 0 R"))];
        let kids: Vec<_> = more.iter().map(|(number, ..)| format!("{number} 0 R")).collect();
        let node = |number: u32, parent: &str, kids: &str, count: usize| {
            (number, format!("<< /Type /Pages {parent} /Kids [{kids}] /Count {count} >>"))
        };
        let (first, rest) = kids.split_first().unwrap();
        objects.push(node(202, "", &format!("{first} 203 0 R"), kids.len()));
        objects.push(node(203, "/Parent 202 0 R", &rest.join(" "), rest.len()));
        for (at, (number, _, text)) in more.iter().enumerate() {
            let parent = if at == 0 { "202 0 R" } else { "203 0 R" };
            let mut page = numbered(*number, text);
            page[0].1 = page[0].1.replace("/Parent 2 0 R", &format!("/Parent {parent}"));
            objects.append(&mut page);
        }
        after(three(""), &objects)
    };
    let (one, two, three) = ((300, 0, "one"), (301, 0, "two"), (302, 0, "three"));
    let new = (303, 0, "new");
    assert_eq!(renumbered(&[one, two, three]), []);
    assert_eq!(renumbered(&[one, new, two, three]), [added(1)]);
    assert_eq!(renumbered(&[one, three]), [removed(1)]);
    assert_eq!(renumbered(&[one, new, three]), [altered(1)]);
    assert_eq!(renumbered(&[new, one, (301, 0, "TWO"), three]), [added(0), altered(2)]);
    // The numbers stay and the pages do not.
    assert_eq!(renumbered(&[(100, 0, "one"), (101, 0, "new"), (102, 0, "two"), (103, 0, "three")]), [added(1)]);
}

#[test]
fn pages_told_apart_only_by_their_images_are_paired_by_them() {
    let scan = |number: u32, text: &str| {
        let mut page = numbered(number, "same");
        page[2].1 = stream("/Subtype /Image", text);
        page
    };
    let texts = ["first", "second", "third"];
    let scans = |from: u32, texts: &[&str]| -> Objects {
        (from..).zip(texts).flat_map(|(number, text)| scan(number, text)).collect()
    };
    let pdf = add(three(""), &scans(100, &texts)).table(ROOT);
    let mut objects = scans(200, &["first", "new", "second", "another", "third"]);
    objects.push(tree(&[200, 201, 202, 203, 204]));
    assert_eq!(after(pdf, &objects), [added(1), added(3)]);
}

#[test]
fn pages_in_another_order_are_removed_and_added() {
    let order = |pages: &[u32]| after(three(""), &[tree(pages)]);
    assert_eq!(order(&[101, 102, 100]), [removed(0), added(2)]);
    assert_eq!(order(&[102, 100, 101]), [removed(2), added(0)]);
    assert_eq!(order(&[102, 101, 100]).len(), 4);
    // The objects stay in their order and swap what they show.
    let mut swapped = numbered(100, "two");
    swapped.extend(numbered(101, "one"));
    assert_eq!(after(three(""), &swapped), [altered(0), altered(1)]);
}

#[test]
fn a_change_in_the_annotations_alone_alters_no_page() {
    let note = "/Annots [<< /Type /Annot /Subtype /Text /Rect [0 0 9 9] >>]";
    let media = "/MediaBox [0 0 200 200]";
    let note_added = || Change::AnnotationAdded { page: 2 };
    assert_eq!(second_page(&format!("{media} {note}")), [note_added()]);
    let changed = second_page(&format!("/MediaBox [0 0 200 300] {note}"));
    assert_eq!(changed, [altered(1), note_added()]);
}

#[test]
fn the_annotations_of_the_pages_after_a_new_one_are_compared_with_their_own() {
    let noted = |text: &str| {
        let note = format!("/Annots [<< /Subtype /Text /Contents ({text}) >>] /MediaBox");
        let page = numbered(102, "three").remove(0).1.replace("/MediaBox", &note);
        (102, page)
    };
    let pdf = add(three(""), &[noted("before")]).table(ROOT);
    let mut objects = numbered(103, "four");
    objects.push(tree(&[103, 100, 101, 102]));
    assert_eq!(after(pdf.clone(), &objects), [added(0)]);
    objects.push(noted("after"));
    let modified = |page| Change::AnnotationModified { page };
    assert_eq!(after(pdf.clone(), &objects), [added(0), modified(4)]);

    // On a page that moved or has another number too.
    let moved = [tree(&[102, 100, 101]), noted("after")];
    assert_eq!(after(pdf.clone(), &moved), [removed(2), added(0), modified(1)]);
    let mut renumbered = numbered(302, "three");
    renumbered[0].1 = noted("before").1.replace("112 0 R", "312 0 R").replace("122 0 R", "322 0 R");
    renumbered.push(tree(&[100, 302, 101]));
    assert_eq!(after(pdf, &renumbered), [removed(2), added(1)]);
}

#[test]
fn a_page_added_is_not_told_twice_by_its_annotations() {
    let mut new = numbered(103, "four");
    let note = "/Annots [<< /Type /Annot /Subtype /Text >>] /Dur 1 /MediaBox";
    new[0].1 = new[0].1.replace("/MediaBox", note);
    new.push(tree(&[100, 101, 102, 103]));
    assert_eq!(after(three(""), &new), [added(3)]);
}

#[test]
fn what_leads_to_another_page_than_before_is_not_silent() {
    let to = |target: &str| CATALOG.replace(">>", &format!("/Extra {target} >>"));
    let pdf = three("/Extra [100 0 R /Fit]");
    let leads = |target: &str| after(pdf.clone(), &[(1, to(target))]);
    assert_eq!(leads("[100 0 R /Fit]"), []);
    assert_eq!(leads("[101 0 R /Fit]"), [unrecognized("Extra/0")]);
    assert_eq!(leads("[2 0 R /Fit]"), [unrecognized("Extra/0")]);
    assert_eq!(leads("[100 0 R /Fit 2 0 R]"), [unrecognized("Extra/2")]);

    // Neither when nothing or a direct object was there.
    for before in ["", "/Extra << >>", "/Extra << /Type /Page >>"] {
        for (target, name) in [("101 0 R", "a page"), ("2 0 R", "the tree")] {
            let changes = after(three(before), &[(1, to(target))]);
            assert_eq!(changes, [unrecognized("Extra")], "{before} to {name}");
        }
    }

    // What names a page follows it to its new number, and is as before if the page is gone.
    let mut moved = numbered(300, "one");
    moved.push(tree(&[300, 101, 102]));
    assert_eq!(after(pdf.clone(), &moved), [unrecognized("Extra/0")]);
    moved.push((1, to("[300 0 R /Fit]")));
    assert_eq!(after(pdf.clone(), &moved), []);
    let without = [tree(&[101, 102])];
    assert_eq!(after(pdf.clone(), &without), [removed(0)]);
    let null = [tree(&[101, 102]), (100, "null".to_owned())];
    assert_eq!(after(pdf, &null), [removed(0)]);
}

#[test]
fn a_resource_that_leads_to_another_page_alters_its_page() {
    let image = |page: u32| (121, stream(&format!("/Subtype /Image /To {page} 0 R"), "image"));
    let pdf = add(three(""), &[image(100)]).table(ROOT);
    assert_eq!(after(pdf.clone(), &[image(100)]), []);
    assert_eq!(after(pdf.clone(), &[image(102)]), [altered(1)]);
    // The other page altered does not alter this one.
    let content = (110, stream("", "other"));
    assert_eq!(after(pdf, &[content]), [altered(0)]);
}

#[test]
fn a_page_tree_that_readers_may_take_in_another_way_is_unrecognized() {
    let (_, sound) = tree(&[100, 101, 102]);
    let with = |from: &str, to: &str| after(three(""), &[(2, sound.replace(from, to))]);
    assert_eq!(with("/Count 3", "/Count 2"), [unrecognized("Pages/Count")]);
    assert_eq!(with("/Count 3", "/Count 3 /Extra 1"), [unrecognized("Pages/Extra")]);
    let twice = with("[100 0 R", "[101 0 R");
    assert!(matches!(twice[..], [Change::Unrecognized { .. }, ..]), "{twice:?}");

    // Some readers inherit through the parent that the page names.
    let elsewhere = numbered(101, "two").remove(0).1;
    let elsewhere = elsewhere.replace("/Parent 2 0 R", "/Parent 60 0 R");
    let other = (60, "<< /Type /Pages /Rotate 90 >>".to_owned());
    let changes = after(three(""), &[(101, elsewhere), other]);
    assert!(changes.contains(&unrecognized("Pages/Kids/1/Parent/Rotate")), "{changes:?}");
}

#[test]
fn an_entry_unknown_in_a_new_node_of_the_tree_is_unrecognized() {
    let node = |more: &str| {
        let mut objects = vec![
            (2, "<< /Type /Pages /Kids [100 0 R 60 0 R] /Count 3 >>".to_owned()),
            (60, format!("<< /Type /Pages /Parent 2 0 R /Kids [101 0 R 102 0 R] /Count 2 {more} >>")),
        ];
        for (number, text) in [(101, "two"), (102, "three")] {
            let page = numbered(number, text).remove(0).1;
            objects.push((number, page.replace("/Parent 2 0 R", "/Parent 60 0 R")));
        }
        objects
    };
    assert_eq!(after(three(""), &node("")), []);
    let path = unrecognized("Pages/Kids/1/Extra");
    assert_eq!(after(three(""), &node("/Extra 1")), std::slice::from_ref(&path));
    let pdf = add(three(""), &node("/Extra 1")).table(ROOT);
    assert_eq!(after(pdf, &node("/Extra 2")), [path]);
}

#[test]
fn a_page_undone_by_a_later_revision_is_in_both() {
    let mut new = numbered(103, "four");
    new.push(tree(&[100, 103, 101, 102]));
    let pdf = add(three(""), &new).table(ROOT);
    let back = tree(&[100, 101, 102]);
    let pdf = update(pdf, &[(back.0, back.1.as_str())]).build();
    let revisions = Document::open(&pdf).unwrap().revisions_after_signing();
    let changes: Vec<_> = revisions.iter().map(|r| r.changes().unwrap().to_vec()).collect();
    assert_eq!(changes, [[added(1)], [removed(1)]]);
}

#[test]
fn a_long_document_with_shared_images_is_compared_within_the_budget() {
    let pages = 600;
    let image = "x".repeat(1 << 20);
    let shown = "/Resources << /Font << /F 9 0 R >> /XObject << /I 50 0 R >> >>";
    let write = |from: u32, image_number: u32, numbers: &[u32]| {
        let shown = shown.replace("50 0 R", &format!("{image_number} 0 R"));
        let mut objects = vec![tree(numbers), (image_number, stream("/Subtype /Image", &image))];
        for number in from..from + pages {
            let turned = (number - from) % 4 * 90;
            objects.push((number, page(2, &format!("{shown} /Rotate {turned}"))));
        }
        objects
    };
    let numbers: Vec<_> = (1_000..1_000 + pages).collect();
    let pdf = add(three(""), &write(1_000, 50, &numbers)).table(ROOT);
    let mut moved: Vec<_> = (2_000..2_000 + pages).collect();
    let mut objects = write(2_000, 51, &[]);
    moved.insert(2, 103);
    objects[0] = tree(&moved);
    objects.extend(numbered(103, "four"));
    assert_eq!(after(pdf, &objects), [added(2)]);
}
