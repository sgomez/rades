//! An annotation that rades adds never enters the `/Kids` of a field that shares the `/Annots`.

use crate::common;

use common::pades::{RSA_SHA256, SIGNING_TIME, complete, sign, sign_with};
use common::pdf::PdfBuilder;
use common::{FixedRng, read};
use rades::DigestAlgorithm::Sha256;
use rades::SigningTime;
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

/// The body of the object `number` in the revision after `pdf`.
fn body(signed: &[u8], pdf: &[u8], number: u32) -> String {
    let added = text(&signed[pdf.len()..]);
    let (_, rest) = added.split_once(&format!("\n{number} 0 obj\n")).unwrap();
    rest.split_once("\nendobj").unwrap().0.to_owned()
}

/// The page `number` has an `/Annots` of its own: the `old` items and one more.
#[track_caller]
fn assert_annots(signed: &[u8], pdf: &[u8], number: u32, old: &[u32]) {
    let page = body(signed, pdf, number);
    let (_, value) = page.split_once("/Annots ").unwrap();
    let value = value.split_once(" /").map_or(value, |(value, _)| value);
    let array = match value.strip_suffix(" 0 R") {
        Some(id) => body(signed, pdf, id.parse().unwrap()),
        None => value.trim_end_matches(">>").trim().to_owned(),
    };
    let items: Vec<u32> = array
        .trim_matches(['[', ']'])
        .split(" 0 R")
        .filter_map(|item| item.trim().parse().ok())
        .collect();
    assert_eq!(items[..old.len()], *old, "{array}");
    assert_eq!(items.len(), old.len() + 1, "{array}");
}

/// Signs, checks that the kids are as they were and that rades opens and signs the result again.
#[track_caller]
fn assert_kids_kept(pdf: &[u8], options: &Options, old: &[u32]) -> Vec<u8> {
    let signed = sign(pdf, options);
    assert!(!writes(&signed, pdf, 6), "the kids were written again");
    assert_annots(&signed, pdf, 3, old);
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
    assert_kids_kept(&sharing("6 0 R"), &Options::default(), &[7]);
}

#[test]
fn a_visible_field_stays_out_of_the_kids_with_or_without_a_copy_on_their_page() {
    let pdf = sharing("6 0 R");
    assert_kids_kept(&pdf, &Options::default().stamp(stamp(&[0])), &[7]);
    assert_kids_kept(&pdf, &Options::default().stamp(stamp(&[1, 0])), &[7]);
    assert_kids_kept(&pdf, &Options::default().stamp(stamp(&[0, 1])), &[7]);
}

#[test]
fn a_copy_in_the_page_of_the_kids_is_not_a_kid() {
    let pdf = sharing("6 0 R");
    let options = Options::default().stamp(stamp(&[0])).field("Other");
    let signed = assert_kids_kept(&pdf, &options, &[7]);
    let fields = Document::open(&signed).unwrap();
    assert_eq!(fields.signature_fields().len(), 2);
}

#[test]
fn the_kids_reached_by_a_chain_of_references_are_kept() {
    assert_kids_kept(&sharing("9 0 R"), &Options::default(), &[7]);
}

#[test]
fn an_empty_kids_is_kept() {
    let pdf = build("<< /FT /Sig /T (Approval) /Kids 6 0 R >>", "[]");
    assert_kids_kept(&pdf, &Options::default(), &[]);
}

#[test]
fn the_kids_of_a_nested_field_are_kept() {
    let pdf = build("<< /FT /Sig /T (Approval) /Kids [10 0 R] >>", "[7 0 R]");
    assert_kids_kept(&pdf, &Options::default(), &[7]);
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
    assert_annots(&stamped, &signed, 3, &[7]);
    Document::open(&stamped).unwrap();
}

#[test]
fn the_kids_of_an_encrypted_pdf_are_kept() {
    let file = common::encrypted::Encrypted::new("unsigned-aes-128");
    let widget = "/Type /Annot /Subtype /Widget /F 4 /Rect [10 20 110 70]";
    let pdf = file.with_new_objects(&[
        (10, "<< /Fields [12 0 R 14 0 R] >>"),
        (
            11,
            "<< /Type /Page /MediaBox [0.0 0.0 200.0 200.0] /Parent 8 0 R /Annots 15 0 R >>",
        ),
        (14, "<< /FT /Sig /Kids 15 0 R >>"),
        (15, "[16 0 R]"),
        (16, &format!("<< {widget} /Parent 14 0 R /P 11 0 R >>")),
    ]);
    let document = Document::open_with_password(&pdf, "owner").unwrap();
    let time = SigningTime::from_unix_seconds(SIGNING_TIME).unwrap();
    let certificate = common::certificate("signer-rsa");
    let rng = &mut common::SeededRng::new(1);
    let options = Options::default();
    let pending = document.sign(&certificate, RSA_SHA256, time, &options, rng);
    let signed = complete(pending.unwrap(), "signer-rsa", RSA_SHA256);
    assert!(!writes(&signed, &pdf, 15), "the kids were written again");
    assert_annots(&signed, &pdf, 11, &[16]);
    let document = Document::open_with_password(&signed, "owner").unwrap();
    let pending = document.sign(&certificate, RSA_SHA256, time, &options, rng);
    let again = complete(pending.unwrap(), "signer-rsa", RSA_SHA256);
    Document::open_with_password(&again, "owner").unwrap();
}
