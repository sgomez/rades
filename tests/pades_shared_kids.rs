//! An annotation that rades adds never enters the `/Kids` of a field that shares the `/Annots`.

mod common;

use common::pades::{sign, sign_with};
use common::pdf::PdfBuilder;
use common::{FixedRng, read};
use rades::DigestAlgorithm::Sha256;
use rades::pades::{Document, Options, Place, Rect, Stamp};

/// Two pages, 3 and 4, and the fields `Approval`, with the array 6 as `/Kids`, and `Other`, whose
/// widget is on the second page. The array 6 is also the `/Annots` of the first page.
fn sharing(kids: &str) -> Vec<u8> {
    build(
        &format!("<< /FT /Sig /T (Approval) /Kids {kids} >>"),
        "[7 0 R]",
    )
}

fn build(approval: &str, array: &str) -> Vec<u8> {
    let widget = "/Type /Annot /Subtype /Widget /F 4 /Rect [10 20 110 70]";
    PdfBuilder::new("1.7")
        .object(
            1,
            "<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [5 0 R 8 0 R] >> >>",
        )
        .object(
            2,
            "<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 /MediaBox [0 0 200 300] >>",
        )
        .object(
            3,
            "<< /Type /Page /Parent 2 0 R /Resources << >> /Annots 6 0 R >>",
        )
        .object(
            4,
            "<< /Type /Page /Parent 2 0 R /Resources << >> /Annots [8 0 R] >>",
        )
        .object(5, approval)
        .object(6, array)
        .object(7, &format!("<< {widget} /Parent 5 0 R /P 3 0 R >>"))
        .object(8, &format!("<< {widget} /FT /Sig /T (Other) /P 4 0 R >>"))
        .object(9, "6 0 R")
        .object(10, "<< /T (Inner) /Parent 5 0 R /Kids 6 0 R >>")
        .table("/Root 1 0 R")
        .build()
}

fn text(pdf: &[u8]) -> String {
    pdf.iter().map(|byte| char::from(*byte)).collect()
}

/// Whether the revision after `pdf` writes the object `number`.
fn writes(signed: &[u8], pdf: &[u8], number: u32) -> bool {
    assert!(signed.starts_with(pdf));
    text(&signed[pdf.len()..]).contains(&format!("\n{number} 0 obj\n"))
}

fn stamp(pages: &[usize]) -> Stamp {
    let places = pages
        .iter()
        .map(|page| Place::new(*page, Rect::new(20.0, 100.0, 180.0, 160.0)));
    Stamp::new(places.collect::<Vec<_>>())
        .text("Signed")
        .rubric(read("jpeg/rgb.jpg"))
}

/// Signs, checks that the kids are as they were and that rades opens and signs the result again.
#[track_caller]
fn assert_kids_kept(pdf: &[u8], options: &Options) -> Vec<u8> {
    let signed = sign(pdf, options);
    assert!(!writes(&signed, pdf, 6), "the kids were written again");
    Document::open(&signed).unwrap();
    let again = sign_with(
        &signed,
        "signer-ecdsa",
        rades::SignatureAlgorithm::Ecdsa(Sha256),
        &Options::default(),
    );
    Document::open(&again).unwrap();
    signed
}

#[test]
fn an_invisible_field_stays_out_of_the_kids() {
    assert_kids_kept(&sharing("6 0 R"), &Options::default());
}

#[test]
fn a_visible_field_stays_out_of_the_kids_with_or_without_a_copy_on_their_page() {
    let pdf = sharing("6 0 R");
    assert_kids_kept(&pdf, &Options::default().stamp(stamp(&[0])));
    assert_kids_kept(&pdf, &Options::default().stamp(stamp(&[1, 0])));
    assert_kids_kept(&pdf, &Options::default().stamp(stamp(&[0, 1])));
}

#[test]
fn a_copy_in_the_page_of_the_kids_is_not_a_kid() {
    let pdf = sharing("6 0 R");
    let options = Options::default().stamp(stamp(&[0])).field("Other");
    let signed = assert_kids_kept(&pdf, &options);
    let fields = Document::open(&signed).unwrap();
    assert_eq!(fields.signature_fields().len(), 2);
}

#[test]
fn the_kids_reached_by_a_chain_of_references_are_kept() {
    assert_kids_kept(&sharing("9 0 R"), &Options::default());
}

#[test]
fn an_empty_kids_is_kept() {
    let pdf = build("<< /FT /Sig /T (Approval) /Kids 6 0 R >>", "[]");
    assert_kids_kept(&pdf, &Options::default());
}

#[test]
fn the_kids_of_a_nested_field_are_kept() {
    let pdf = build("<< /FT /Sig /T (Approval) /Kids [10 0 R] >>", "[7 0 R]");
    assert_kids_kept(&pdf, &Options::default());
}

#[test]
fn a_document_time_stamp_leaves_the_kids_as_they_were() {
    let pdf = sharing("6 0 R");
    let signed = sign(&pdf, &Options::default().field("Other"));
    let pending = Document::open(&signed)
        .unwrap()
        .document_time_stamp(Sha256, 2560, &mut FixedRng(0x91))
        .unwrap();
    let token = common::tsa::token("bt-doc-shared-kids", pending.request());
    let stamped = pending.complete(&token).unwrap();
    assert!(!writes(&stamped, &signed, 6));
    Document::open(&stamped).unwrap();
}
