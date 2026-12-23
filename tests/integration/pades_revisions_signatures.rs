//! The signatures, time stamps and empty signature fields that a revision adds, as changes.

use crate::common;
use crate::pades_revisions::{FORM, ROOT, SIGNED, SIGNATURE, last, signed_with, update};

use common::pades::sign;
use common::pdf::{PdfBuilder, one_page};
use rades::pades::{Change, Document, Options, Place, Rect, Stamp};

const PAGE_WITH: &str = "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Resources << >> /Annots";
const OTHER_SIGNATURE: &str = "<< /SubFilter /ETSI.CAdES.detached /Contents <3001> >>";
const NEW: &str = "<< /Subtype /Widget /FT /Sig /T (Other) /V 8 0 R /P 3 0 R >>";
const EMPTY: &str = "<< /Subtype /Widget /FT /Sig /T (Other) /Rect [0 0 9 9] /P 3 0 R /F 4 >>";

fn signature(field: &str, new_field: bool) -> Change {
    let field = field.to_owned();
    Change::SignatureAdded { field, new_field }
}

fn text_added(field: &str) -> Change {
    let field = field.to_owned();
    Change::FieldAdded { field }
}

fn unrecognized(path: &str) -> Change {
    let path = path.split('/').map(str::to_owned).collect();
    Change::Unrecognized { path }
}

fn altered() -> Change {
    let field = "Approval".to_owned();
    Change::SignatureAltered { field }
}

/// The changes of a revision with these objects after a signature.
fn after(objects: &[(u32, &str)]) -> Vec<Change> {
    last(update(signed_with(&[]), objects))
}

#[test]
fn a_co_signature_of_rades_is_one_change() {
    let once = sign(&one_page("", &[]).build(), &Options::default());
    let rect = Rect::new(10.0, 10.0, 100.0, 50.0);
    let stamp = Stamp::new([Place::new(0, rect)]).text("Approved");
    for options in [Options::default(), Options::default().stamp(stamp)] {
        let twice = PdfBuilder::after(sign(&once, &options));
        assert_eq!(last(twice), [signature("Signature2", true)]);
    }
}

#[test]
fn a_signature_in_a_new_field_is_one_change_however_the_form_is_laid_out() {
    let page = format!("{PAGE_WITH} [7 0 R] >>");
    let page_apart = format!("{PAGE_WITH} 9 0 R >>");
    let form = "<< /Fields [4 0 R 7 0 R] /SigFlags 3 >>";
    let form_apart = "<< /Fields 10 0 R /SigFlags 3 >>";
    let in_catalog = format!("<< /Type /Catalog /Pages 2 0 R /AcroForm {form} >>");
    let common = [(7, NEW), (8, OTHER_SIGNATURE)];
    for layout in [
        vec![(3, page.as_str()), (6, form)],
        vec![(3, &page), (6, "<< /Fields [7 0 R 4 0 R] >>")],
        vec![(3, &page_apart), (9, "[7 0 R]"), (6, form_apart), (10, "[4 0 R 7 0 R]")],
        vec![(3, &page), (1, &in_catalog)],
    ] {
        let changes = after(&[&common[..], &layout].concat());
        assert_eq!(changes, [signature("Other", true)], "{layout:?}");
    }
}

#[test]
fn a_new_field_below_others_has_its_full_name() {
    let group = "<< /T (Group) /Kids [9 0 R] >>";
    let sub = "<< /T (Sub) /Parent 7 0 R /Kids [10 0 R] >>";
    let field = "<< /T (Other) /Parent 9 0 R /FT /Sig /V 8 0 R /Kids [11 0 R] >>";
    let widget = "<< /Subtype /Widget /Parent 10 0 R /P 3 0 R >>";
    let page = format!("{PAGE_WITH} [11 0 R] >>");
    let form = "<< /Fields [4 0 R 7 0 R] >>";
    let mut objects = vec![
        (3, page.as_str()),
        (6, form),
        (7, group),
        (8, OTHER_SIGNATURE),
        (9, sub),
        (10, field),
        (11, widget),
    ];
    let added = signature("Group.Sub.Other", true);
    assert_eq!(after(&objects), [signature("Group.Sub.Other", true)]);

    // With a field of another type next to it.
    objects[4].1 = "<< /T (Sub) /Parent 7 0 R /Kids [10 0 R 12 0 R] >>";
    objects.push((12, "<< /T (Text) /FT /Tx /Parent 9 0 R >>"));
    assert_eq!(after(&objects), [added, text_added("Group.Sub.Text")]);

    // In a group that was there.
    let before = [(6, form), (7, "<< /T (Group) /Kids [] >>")];
    let pdf = update(signed_with(&[]), &before);
    let below = [
        (3, page.as_str()),
        (7, "<< /T (Group) /Kids [10 0 R] >>"),
        (8, OTHER_SIGNATURE),
        (10, field),
        (11, widget),
    ];
    assert_eq!(last(update(pdf, &below)), [signature("Group.Other", true)]);
}

#[test]
fn a_signature_in_an_empty_field_is_one_change_with_what_is_seen_of_it() {
    let form = "<< /Fields [4 0 R 7 0 R] >>";
    let page = format!("{PAGE_WITH} [7 0 R] >>");
    let filled = "<< /Subtype /Widget /FT /Sig /T (Other) /Rect [0 0 9 9] /P 3 0 R /F 132 \
                  /V 8 0 R /AP << /N 9 0 R >> >>";
    let appearance = "<< /Type /XObject /Length 0 >>\nstream\n\nendstream";
    let signed = [(7, filled), (8, OTHER_SIGNATURE), (9, appearance)];
    let empty = signed_with(&[]);
    let empty = update(empty, &[(3, &page), (6, form), (7, EMPTY)]);
    assert_eq!(last(update(empty.clone(), &signed)), [signature("Other", false)]);

    // What signing does not change is still a change of its own.
    let renamed = filled.replace("/T ", "/TU (Pay) /T ");
    let signed = [(7, renamed.as_str()), (8, OTHER_SIGNATURE), (9, appearance)];
    assert_eq!(
        last(update(empty, &signed)),
        [signature("Other", false), unrecognized("AcroForm/Fields/1/TU")]
    );

    // With its widget apart.
    let page = format!("{PAGE_WITH} [10 0 R] >>");
    let field = |value: &str| format!("<< /FT /Sig /T (Other) /Kids [10 0 R] {value} >>");
    let widget = |more: &str| format!("<< /Subtype /Widget /Parent 7 0 R {more} >>");
    let objects = [(3, page.as_str()), (6, form), (7, &field("")), (10, &widget(""))];
    let empty = update(signed_with(&[]), &objects);
    let signed = [
        (7, field("/V 8 0 R")),
        (8, OTHER_SIGNATURE.to_owned()),
        (9, appearance.to_owned()),
        (10, widget("/AP << /N 9 0 R >>")),
    ];
    let signed = signed.each_ref().map(|(n, body)| (*n, body.as_str()));
    assert_eq!(last(update(empty, &signed)), [signature("Other", false)]);
}

#[test]
fn a_space_reserved_before_and_filled_now_is_a_signature_added() {
    let form = "<< /Fields [4 0 R 7 0 R] >>";
    let unfilled = "<< /SubFilter /ETSI.CAdES.detached /Contents <0000> >>";
    let pdf = update(signed_with(&[]), &[(6, form), (7, NEW), (8, unfilled)]);
    let pdf = update(pdf, &[(8, OTHER_SIGNATURE)]);
    assert_eq!(last(pdf), [signature("Other", false)]);
}

#[test]
fn the_perms_of_a_new_certification_belong_to_its_signature() {
    let certification = "<< /SubFilter /ETSI.CAdES.detached /Contents <3001> /Reference \
                         [<< /TransformMethod /DocMDP /TransformParams << /P 2 >> >>] >>";
    let changes = |signature: &str, perms: &str| {
        let catalog =
            format!("<< /Type /Catalog /Pages 2 0 R /AcroForm 6 0 R /Perms {perms} >>");
        let form = "<< /Fields [4 0 R 7 0 R] >>";
        after(&[(1, &catalog), (6, form), (7, NEW), (8, signature), (9, "<< /DocMDP 8 0 R >>")])
    };
    let added = [signature("Other", true)];
    let with = |path: &str| [signature("Other", true), unrecognized(path)];
    assert_eq!(changes(certification, "<< /DocMDP 8 0 R >>"), added);
    assert_eq!(changes(certification, "9 0 R"), added);
    let rights = "<< /DocMDP 8 0 R /UR3 5 0 R >>";
    assert_eq!(changes(certification, rights), with("Perms/UR3"));
    // Of an earlier signature, or of one that does not certify.
    assert_eq!(changes(certification, "<< /DocMDP 5 0 R >>"), with("Perms"));
    assert_eq!(changes(OTHER_SIGNATURE, "<< /DocMDP 8 0 R >>"), with("Perms"));

    let form = "<< /Fields [4 0 R 7 0 R] >>";
    let certified = "<< /Type /Catalog /Pages 2 0 R /AcroForm 6 0 R /Perms << /DocMDP 5 0 R >> >>";
    let replaced = certified.replace("DocMDP 5", "DocMDP 8");
    let pdf = update(signed_with(&[]), &[(1, certified)]);
    let objects = [(1, replaced.as_str()), (6, form), (7, NEW), (8, certification)];
    let changes = last(update(pdf, &objects));
    let field = "Approval".to_owned();
    let another = Change::CertificationAltered { field };
    assert_eq!(changes, [signature("Other", true), another]);

    // It names the field, which holds the signature.
    let direct = NEW.replace("8 0 R", certification);
    let named = certified.replace("DocMDP 5", "DocMDP 7");
    assert_eq!(after(&[(1, &named), (6, form), (7, &direct)]), with("Perms"));
}

#[test]
fn an_empty_signature_field_is_a_change_of_its_own() {
    let page = format!("{PAGE_WITH} [7 0 R] >>");
    let form = "<< /Fields [4 0 R 7 0 R] /SigFlags 1 >>";
    let field = "Other".to_owned();
    let pdf = sign(&one_page("", &[]).build(), &Options::default());
    let objects = [(3, page.as_str()), (6, form), (7, EMPTY)];
    assert_eq!(after(&objects), [Change::SignatureFieldAdded { field: field.clone() }]);

    let catalog = "<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [5 0 R 7 0 R] /SigFlags 3 >> \
                   /Extensions << /ADBE << /BaseVersion /1.7 /ExtensionLevel 8 >> >> >>";
    let page = format!("{PAGE_WITH} [5 0 R 7 0 R] >>");
    let pdf = update(PdfBuilder::after(pdf), &[(1, catalog), (3, &page), (7, EMPTY)]);
    common::assert_golden("pades/changes-empty-field.pdf", &pdf.clone().build());
    assert_eq!(last(pdf), [Change::SignatureFieldAdded { field }]);
}

#[test]
fn a_document_time_stamp_is_told_by_its_token() {
    let added = Change::DocumentTimeStampAdded { field: "Signature2".into() };
    let stamped = common::read("pades/bt-doc-rsa.pdf");
    assert_eq!(last(PdfBuilder::after(stamped)), [added]);

    let false_token = "<< /Type /DocTimeStamp /SubFilter /ETSI.RFC3161 /Contents <3001> >>";
    let form = "<< /Fields [4 0 R 7 0 R] >>";
    let changes = after(&[(6, form), (7, NEW), (8, false_token)]);
    assert_eq!(changes, [signature("Other", true)]);
}

#[test]
fn the_flags_of_the_form_come_only_with_a_signature() {
    let flags = [(6, "<< /Fields [4 0 R] /SigFlags 3 >>")];
    assert_eq!(after(&flags), [unrecognized("AcroForm/SigFlags")]);
    let form = "<< /Fields [4 0 R 7 0 R] /SigFlags 3 >>";
    let changes = after(&[(6, form), (7, "<< /FT /Tx /T (Text) >>")]);
    assert_eq!(changes, [text_added("Text"), unrecognized("AcroForm/SigFlags")]);
}

#[test]
fn a_signature_hides_no_other_change_of_its_revision() {
    let form = "<< /Fields [4 0 R 7 0 R] >>";
    let signed = |objects: &[(u32, &str)]| {
        after(&[&[(6, form), (7, NEW), (8, OTHER_SIGNATURE)], objects].concat())
    };
    let turned = "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Resources << >> /Rotate 90 /Annots [7 0 R] >>";
    assert_eq!(signed(&[(3, turned)]), [signature("Other", true), Change::PageAltered { page: 1 }]);
    let page = format!("{PAGE_WITH} [9 0 R 7 0 R] >>");
    let note = "<< /Subtype /FreeText >>";
    let noted = [signature("Other", true), Change::AnnotationAdded { page: 1 }];
    assert_eq!(signed(&[(3, &page), (9, note)]), noted);
    let reason = SIGNATURE.replacen("<<", "<< /Reason (Other)", 1);
    assert_eq!(signed(&[(5, &reason)]), [signature("Other", true), altered()]);
    let text = [(6, "<< /Fields [7 0 R 4 0 R 9 0 R] >>"), (9, "<< /FT /Tx /T (Text) >>")];
    assert_eq!(signed(&text), [signature("Other", true), text_added("Text")]);
    let field = "Approval".to_owned();
    let removed = Change::SignatureRemoved { field };
    // One signature more that takes the place of the first.
    assert_eq!(
        signed(&[(6, "<< /Fields [7 0 R] >>")]),
        [signature("Other", true), removed]
    );
}

#[test]
fn a_new_field_in_the_object_of_something_older_does_not_hide_it() {
    // The new signature field takes the number of an annotation that was on the page.
    let page = format!("{PAGE_WITH} [7 0 R] >>");
    let note = [(3, page.as_str()), (7, "<< /Subtype /Text /P 3 0 R >>")];
    let pdf = update(signed_with(&note), &[(6, "<< /Fields [4 0 R 7 0 R] >>"), (7, NEW), (8, OTHER_SIGNATURE)]);
    let changes = last(pdf);
    let removed = Change::AnnotationRemoved { page: 1 };
    assert_eq!(changes, [signature("Other", true), removed]);
    // An earlier field under another name.
    let renamed = SIGNED.replace("Approval", "Other");
    assert_eq!(after(&[(4, &renamed)]), [altered()]);
}

#[test]
fn a_signature_that_replaces_another_is_not_one_added() {
    let changes = after(&[(5, OTHER_SIGNATURE)]);
    assert_eq!(changes, [altered()]);
    let pdf = update(signed_with(&[]), &[(6, FORM), (5, OTHER_SIGNATURE)]).table(ROOT);
    let document = pdf.build();
    let revisions = Document::open(&document).unwrap().revisions_after_signing();
    assert_eq!(revisions[0].signature_field(), Some("Approval"));
}
