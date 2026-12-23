//! The earlier signatures and certifications that a revision alters or removes.

use crate::common;
use crate::pades_revisions_fields::unrecognized;
use crate::pades_revisions::{CATALOG, SIGNATURE, SIGNED, last, signed_with, update};

use common::pdf::{PdfBuilder, one_page};
use common::pades::sign;
use rades::pades::{Change, Edit, Options, Place, Rect, Stamp};

const WIDGET: &str = "<< /Type /Annot /Subtype /Widget /FT /Sig /T (Approval) /V 5 0 R /P 3 0 R \
                      /Rect [0 0 9 9] /F 4 /AP << /N 7 0 R >> >>";
const APPEARANCE: &str = "<< /Subtype /Form /BBox [0 0 9 9] /Length 3 >>\nstream\n1 g\nendstream";
const FIELDS: &str = "<< /Fields [4 0 R] /SigFlags 3 >>";
const CERTIFICATION: &str = "<< /SubFilter /ETSI.CAdES.detached /Contents <3000> /Reference \
                             [<< /TransformMethod /DocMDP /Data 1 0 R /TransformParams << /P 2 >> >>] >>";
const OTHER: &str = "<< /Subtype /Widget /FT /Sig /T (Other) /V 8 0 R /P 3 0 R >>";
const OTHER_SIGNATURE: &str = "<< /SubFilter /ETSI.CAdES.detached /Contents <3001> >>";

fn page(annotations: &str) -> String {
    let page = "/Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Resources << >>";
    format!("<< {page} /Annots [{annotations}] >>")
}

fn altered(field: &str) -> Change {
    let field = field.to_owned();
    Change::SignatureAltered { field }
}

fn removed(field: &str) -> Change {
    let field = field.to_owned();
    Change::SignatureRemoved { field }
}

fn certification_altered() -> Change {
    let field = "Approval".to_owned();
    Change::CertificationAltered { field }
}

fn certification_removed() -> Change {
    let field = "Approval".to_owned();
    Change::CertificationRemoved { field }
}

fn other_added() -> Change {
    let field = "Other".to_owned();
    Change::SignatureAdded {
        field,
        new_field: true,
    }
}

/// A PDF with a visible signature on its page.
fn visible() -> PdfBuilder {
    let page = page("4 0 R");
    let objects = [
        (3, page.as_str()),
        (4, WIDGET),
        (5, SIGNATURE),
        (6, FIELDS),
        (7, APPEARANCE),
    ];
    one_page("/AcroForm 6 0 R", &objects)
}

fn after(objects: &[(u32, &str)]) -> Vec<Change> {
    last(update(visible(), objects))
}

#[test]
fn a_signature_with_its_dictionary_field_or_appearance_changed_is_one_change() {
    let other_appearance = APPEARANCE.replace("1 g", "0 g");
    let entry = |from: &str, to: &str| WIDGET.replace(from, to);
    for (number, body) in [
        (5, SIGNATURE.replacen("<<", "<< /Reason (Other)", 1)),
        (5, SIGNATURE.replace("3000", "3001")),
        (5, SIGNATURE.replace("ETSI.CAdES.detached", "adbe.pkcs7.detached")),
        (7, other_appearance),
        (4, entry("/AP << /N 7 0 R >>", "")),
        (4, entry("/F 4", "/F 2")),
        (4, entry("[0 0 9 9]", "[0 0 0 0]")),
        (4, entry("/F 4", "/F 4 /Lock << /Action /All >>")),
        (4, entry("/F 4", "/F 4 /Parent 5 0 R")),
        // Its contents tell which one it was.
        (4, entry("Approval", "Other")),
        // No longer seen on its page.
        (3, page("")),
    ] {
        assert_eq!(after(&[(number, &body)]), [altered("Approval")], "{body}");
    }
    // An automatic action is also told apart.
    let body = entry("/F 4", "/F 4 /AA << /U << /S /JavaScript >> >>");
    let both = [altered("Approval"), Change::AutomaticAction(Edit::Added)];
    assert_eq!(after(&[(4, &body)]), both);
}

#[test]
fn a_document_time_stamp_is_an_earlier_signature_too() {
    let stamp = "<< /Type /DocTimeStamp /SubFilter /ETSI.RFC3161 /Contents <3000> >>";
    let pdf = update(signed_with(&[]), &[(5, stamp)]);
    let renamed = stamp.replacen("<<", "<< /Name (Other)", 1);
    assert_eq!(last(update(pdf.clone(), &[(5, &renamed)])), [altered("Approval")]);
    let none = [(6, "<< /Fields [] >>")];
    assert_eq!(last(update(pdf, &none)), [removed("Approval")]);
}

#[test]
fn a_signature_removed_is_one_change_however_it_goes() {
    let no_annotations = page("").replace("/Annots []", "");
    let empty = WIDGET.replace("/V 5 0 R", "");
    let bare = empty.replace("/AP << /N 7 0 R >>", "");
    let no_form = "<< /Type /Catalog /Pages 2 0 R >>";
    let page = page("");
    for objects in [
        vec![(3, page.as_str()), (6, "<< /Fields [] /SigFlags 3 >>")],
        vec![(3, &no_annotations), (6, "<< /Fields [] /SigFlags 0 >>")],
        vec![(3, &page), (6, "<< >>")],
        vec![(3, &page), (1, no_form)],
        // Its widget stays on the page.
        vec![(1, no_form)],
        // The field stays, empty.
        vec![(4, &empty)],
        vec![(4, &bare)],
        vec![(5, "null")],
        vec![(5, "<< /SubFilter /ETSI.CAdES.detached /Contents <0000> >>")],
    ] {
        assert_eq!(after(&objects), [removed("Approval")], "{objects:?}");
    }
}

#[test]
fn a_signature_removed_hides_nothing_else_that_goes_from_the_form() {
    let no_form = "<< /Type /Catalog /Pages 2 0 R >>";
    let form = "<< /Fields [4 0 R 8 0 R] /SigFlags 3 >>";
    let with_text = update(visible(), &[(6, form), (8, "<< /FT /Tx /T (Text) >>")]);
    let changes = last(update(with_text, &[(1, no_form)]));
    assert_eq!(changes, [removed("Approval"), unrecognized("AcroForm")]);
    // Nor what is left where it was.
    let changes = after(&[(6, "<< /Fields [null] /SigFlags 3 >>")]);
    assert_eq!(changes, [removed("Approval"), unrecognized("AcroForm/Fields/0")]);
}

#[test]
fn the_widget_of_a_signature_is_compared_where_it_is_apart_from_its_field() {
    let apart = WIDGET.replace(">> >>", ">> /Kids [8 0 R] >>");
    let shown = "<< /Subtype /Widget /Parent 4 0 R /P 3 0 R /Rect [0 0 9 9] /F 4 /AP << /N 7 0 R >> >>";
    let hidden = shown.replace("/F 4", "/F 2");
    let (page_4, page_8) = (page("4 0 R"), page("8 0 R"));
    let with = |widget: &str| update(visible(), &[(3, &page_8), (4, &apart), (8, widget)]);
    assert_eq!(last(update(with(shown), &[])), []);
    assert_eq!(last(update(with(shown), &[(8, &hidden)])), [altered("Approval")]);
    // The field gets a widget apart, or takes the place of the one it had.
    assert_eq!(last(with(&hidden)), [altered("Approval")]);
    let taken = [(3, &*page_4), (4, WIDGET)];
    assert_eq!(last(update(with(&hidden), &taken)), [altered("Approval")]);
}

#[test]
fn a_signature_under_another_number_in_another_place_of_the_form_is_told_once() {
    let text = "<< /FT /Tx /T (Text) >>";
    let looser = CERTIFICATION.replace("/P 2", "/P 3");
    let moved = |field: &str, signature: &str| {
        let form = "<< /Fields [4 0 R 7 0 R] >>";
        let pdf = update(signed_with(&[]), &[(5, CERTIFICATION), (6, form), (7, text)]);
        let form = "<< /Fields [7 0 R 14 0 R] >>";
        last(update(pdf, &[(5, signature), (6, form), (14, field)]))
    };
    let locked = SIGNED.replace(">>", "/Lock << /Action /All >> >>");
    assert_eq!(moved(&locked, CERTIFICATION), [altered("Approval")]);
    assert_eq!(moved(SIGNED, &looser), [certification_altered()]);
    // Nothing else says that it moved.
    let found = moved(SIGNED, CERTIFICATION);
    assert!(found.contains(&unrecognized("AcroForm/Fields/1/T")), "{found:?}");
}

#[test]
fn a_form_with_xfa_data_does_not_go_unmentioned_with_its_signature() {
    let form = FIELDS.replace("/SigFlags", "/XFA (data) /SigFlags");
    let pdf = update(visible(), &[(6, &form)]);
    let changes = last(update(pdf, &[(1, "<< /Type /Catalog /Pages 2 0 R >>")]));
    let form = Change::Unrecognized {
        path: vec!["AcroForm".to_owned()],
    };
    assert_eq!(changes, [removed("Approval"), form]);
}

#[test]
fn a_field_below_others_goes_with_those_that_only_held_it() {
    let group = |kids: &str| format!("<< /T (Group) /Kids [{kids}] >>");
    let field = "<< /T (Approval) /Parent 9 0 R /FT /Sig /V 5 0 R /Kids [10 0 R] >>";
    let widget = "<< /Subtype /Widget /Parent 4 0 R /P 3 0 R /F 4 /AP << /N 7 0 R >> >>";
    let text = "<< /T (Text) /FT /Tx /Parent 9 0 R >>";
    let with = |kids: &str| {
        let objects = [
            (3, page("10 0 R")),
            (4, field.to_owned()),
            (5, SIGNATURE.to_owned()),
            (6, "<< /Fields [9 0 R] >>".to_owned()),
            (7, APPEARANCE.to_owned()),
            (9, group(kids)),
            (10, widget.to_owned()),
            (11, text.to_owned()),
        ];
        one_page("/AcroForm 6 0 R", &objects.each_ref().map(|(n, b)| (*n, b.as_str())))
    };
    let name = "Group.Approval";
    let page = page("");
    let none = [(3, page.as_str()), (6, "<< /Fields [] >>")];
    assert_eq!(last(update(with("4 0 R"), &none)), [removed(name)]);
    let only_text = group("11 0 R");
    let without = [(3, page.as_str()), (9, only_text.as_str())];
    assert_eq!(last(update(with("4 0 R 11 0 R"), &without)), [removed(name)]);

    let hidden = widget.replace("/F 4", "/F 2");
    assert_eq!(last(update(with("4 0 R"), &[(10, &hidden)])), [altered(name)]);
    let second = field.replace("[10 0 R]", "[10 0 R 12 0 R]");
    let twice = [(4, second.as_str()), (12, widget)];
    assert_eq!(last(update(with("4 0 R"), &twice)), [altered(name)]);
    let astray = field.replace("/Parent 9", "/Parent 6");
    assert_eq!(last(update(with("4 0 R"), &[(4, &astray)])), [altered(name)]);
}

#[test]
fn a_signature_that_its_field_inherits_is_compared_too() {
    let objects = [
        (4, "<< /T (Group) /FT /Sig /V 5 0 R /Kids [8 0 R] >>"),
        (5, SIGNATURE),
        (6, "<< /Fields [4 0 R] >>"),
        (8, "<< /T (Approval) /Parent 4 0 R >>"),
    ];
    let pdf = one_page("/AcroForm 6 0 R", &objects);
    let reason = SIGNATURE.replacen("<<", "<< /Reason (Other)", 1);
    assert_eq!(last(update(pdf, &[(5, &reason)])), [altered("Group.Approval")]);
}

#[test]
fn a_signature_copied_to_another_field_is_not_the_one_altered() {
    let copy = OTHER.replace("8 0 R", "5 0 R");
    let form = "<< /Fields [7 0 R 4 0 R] >>";
    let changes = last(update(signed_with(&[]), &[(6, form), (7, &copy)]));
    let path = ["AcroForm", "Fields", "0"].map(str::to_owned).to_vec();
    assert_eq!(changes, [Change::Unrecognized { path }]);

    // Now it is only there.
    let form = "<< /Fields [7 0 R] >>";
    let changes = last(update(signed_with(&[]), &[(6, form), (7, &copy)]));
    assert_eq!(changes, [altered("Approval")]);
}

#[test]
fn a_signature_under_other_numbers_is_the_same() {
    let widget = WIDGET.replace("5 0 R", "15 0 R").replace("7 0 R", "17 0 R");
    let objects = [
        (3, &page("14 0 R")[..]),
        (6, "<< /Fields [14 0 R] /SigFlags 3 >>"),
        (14, &widget),
        (15, SIGNATURE),
        (17, APPEARANCE),
    ];
    assert_eq!(after(&objects), []);
    let hidden = widget.replace("/F 4", "/F 2");
    let mut hiding = objects;
    hiding[2].1 = &hidden;
    assert_eq!(after(&hiding), [altered("Approval")]);
}

#[test]
fn what_replaces_a_removed_signature_is_told_apart() {
    let form = "<< /Fields [7 0 R] /SigFlags 3 >>";
    let page = page("7 0 R");
    let objects = [(3, page.as_str()), (6, form), (7, OTHER), (8, OTHER_SIGNATURE)];
    assert_eq!(after(&objects), [other_added(), removed("Approval")]);

    // In the object of the one removed.
    let note = "<< /Type /Annot /Subtype /Text /Rect [0 0 9 9] >>";
    let changes = after(&[(4, note), (6, "<< /Fields [] /SigFlags 3 >>")]);
    assert_eq!(changes, [removed("Approval"), Change::AnnotationAdded { page: 1 }]);
}

#[test]
fn a_change_in_what_the_page_uses_too_is_also_of_the_page() {
    let page = |more: &str| page("4 0 R").replace("/Annots", &format!("{more} /Annots"));
    let pdf = update(visible(), &[(3, &page("/Contents 7 0 R"))]);
    let changes = last(update(pdf, &[(7, &APPEARANCE.replace("1 g", "0 g"))]));
    assert_eq!(changes, [Change::PageAltered { page: 1 }, altered("Approval")]);
}

#[test]
fn a_new_catalog_is_no_change_to_the_signature_whose_reference_names_the_older() {
    let form = "<< /Fields [4 0 R 7 0 R] /SigFlags 3 >>";
    let pdf = update(signed_with(&[]), &[(5, CERTIFICATION)]);
    let pdf = pdf.object(20, CATALOG).object(6, form).object(7, OTHER);
    let pdf = pdf.object(8, OTHER_SIGNATURE).table("/Root 20 0 R");
    assert_eq!(last(pdf), [other_added()]);
}

/// A PDF with a certification and its `/Perms`.
fn certified() -> PdfBuilder {
    let catalog = CATALOG.replace(">>", "/Perms << /DocMDP 5 0 R >> >>");
    let objects = [(4, WIDGET), (5, CERTIFICATION), (6, FIELDS), (7, APPEARANCE)];
    let pdf = one_page("/AcroForm 6 0 R", &objects);
    update(pdf, &[(1, &catalog), (3, &page("4 0 R"))])
}

#[test]
fn a_certification_is_altered_in_its_signature_or_in_the_perms() {
    let catalog = |perms: &str| CATALOG.replace(">>", &format!("/Perms {perms} >>"));
    let changes = |objects: &[(u32, &str)]| last(update(certified(), objects));
    let looser = CERTIFICATION.replace("/P 2", "/P 3");
    assert_eq!(changes(&[(5, &looser)]), [certification_altered()]);
    let another = [(1, &catalog("<< /DocMDP 9 0 R >>")[..]), (9, &looser)];
    assert_eq!(changes(&another), [certification_altered()]);

    let plain = SIGNATURE;
    for objects in [
        vec![(5, plain)],
        vec![(1, CATALOG)],
        vec![(1, CATALOG), (5, plain)],
        vec![(1, &catalog("<< >>"))],
    ] {
        assert_eq!(changes(&objects), [certification_removed()], "{objects:?}");
    }

    // The same one, under another number.
    let copied = [(1, &catalog("<< /DocMDP 9 0 R >>")[..]), (9, CERTIFICATION)];
    assert_eq!(changes(&copied), []);
    // What does not change its level is of the signature.
    let more = CERTIFICATION.replace("/P 2 >>", "/P 2 /V /1.2 >>");
    assert_eq!(changes(&[(5, &more)]), [altered("Approval")]);
    let both = looser.replacen("<<", "<< /Reason (Other)", 1);
    let expected = [altered("Approval"), certification_altered()];
    assert_eq!(changes(&[(5, &both)]), expected);
}

#[test]
fn a_certification_goes_with_its_signature() {
    let page = page("");
    let form = (6, "<< /Fields [] >>");
    let gone = [(3, page.as_str()), (1, CATALOG), form];
    assert_eq!(last(update(certified(), &gone)), [removed("Approval")]);
    // The /Perms still name it.
    let gone = [(3, page.as_str()), form];
    assert_eq!(last(update(certified(), &gone)), [removed("Approval")]);
    // They name another.
    let catalog = CATALOG.replace(">>", "/Perms << /DocMDP 8 0 R >> >>");
    let other = CERTIFICATION.replace("3000", "3001");
    let replaced = [
        (1, catalog.as_str()),
        (3, page.as_str()),
        (6, "<< /Fields [9 0 R] /SigFlags 3 >>"),
        (8, &other),
        (9, OTHER),
    ];
    let expected = [other_added(), removed("Approval"), certification_altered()];
    assert_eq!(last(update(certified(), &replaced)), expected);
}

#[test]
fn a_replaced_stamp_of_a_signed_field_is_one_change_though_it_has_copies() {
    let two_pages = PdfBuilder::new("1.7")
        .object(1, "<< /Type /Catalog /Pages 2 0 R >>")
        .object(2, "<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 >>");
    let blank = "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Resources << >> >>";
    let two_pages = two_pages.object(3, blank).object(4, blank).table("/Root 1 0 R");
    let place = |page| Place::new(page, Rect::new(10.0, 10.0, 100.0, 50.0));
    let stamp = Stamp::new([place(0), place(1)]).text("Approved");
    let signed = sign(&two_pages.build(), &Options::default().stamp(stamp));
    let text: String = signed.iter().map(|b| char::from(*b)).collect();
    let widget = text.split_once("/Subtype /Widget").unwrap().1;
    let shown = widget.split_once("/N ").unwrap().1.split_once(' ').unwrap().0;
    let shown = shown.parse().unwrap();
    let pdf = update(PdfBuilder::after(signed), &[(shown, APPEARANCE)]);
    let changes = last(pdf);
    assert_eq!(changes[0], altered("Signature1"), "{changes:?}");
    let copy = |change: &Change| matches!(change, Change::AnnotationModified { page: 2 });
    assert!(changes[1..].iter().all(copy), "{changes:?}");
}

#[test]
fn co_signing_a_time_stamped_or_stamped_pdf_alters_no_signature() {
    for name in ["bt-doc-certified-3-then-copies", "certified-3-then-copies"] {
        let pdf = common::read(&format!("pades-copies/{name}.pdf"));
        let changes = last(PdfBuilder::after(sign(&pdf, &Options::default())));
        assert!(matches!(changes[..], [Change::SignatureAdded { .. }]), "{changes:?}");
    }
}

#[test]
fn a_field_filled_in_hides_nothing_of_an_earlier_signature_in_the_same_group() {
    let text = |value: &str| format!("<< /T (Text) /FT /Tx /Parent 9 0 R /V ({value}) >>");
    let group = "<< /T (Group) /Kids [4 0 R 11 0 R] >>";
    let field = WIDGET.replace("/T ", "/Parent 9 0 R /T ");
    let before = [
        (3, &page("4 0 R")[..]),
        (4, &field),
        (5, SIGNATURE),
        (6, "<< /Fields [9 0 R] >>"),
        (7, APPEARANCE),
        (9, group),
        (11, &text("One")),
    ];
    let pdf = one_page("/AcroForm 6 0 R", &before);
    let two = (11, &text("Two")[..]);
    let filled = Change::FieldFilled {
        field: "Group.Text".to_owned(),
    };
    let hidden = field.replace("/F 4", "/F 2");
    let changes = last(update(pdf.clone(), &[two, (4, &hidden)]));
    assert_eq!(changes, [altered("Group.Approval"), filled.clone()]);
    let only_text = "<< /T (Group) /Kids [11 0 R] >>";
    let changes = last(update(pdf, &[two, (3, &page("")), (9, only_text)]));
    assert_eq!(changes, [removed("Group.Approval"), filled]);
}
