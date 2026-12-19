//! A stamp on several pages: one signature, and stamp copies on the pages without its field.

use crate::common;

use common::pades::{RSA_SHA256, SIGNING_TIME, complete, pending, sign, sign_with};
use common::pdf::{PdfBuilder, replace};
use common::{SeededRng, assert_golden, read};
use rades::pades::{CertificationLevel, Document, Options, PdfError, Place, Rect, Stamp};
use rades::{DigestAlgorithm, Error, SignatureAlgorithm, SigningTime};

const ECDSA: SignatureAlgorithm = SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256);
const TEXT: &str = "Firmado por: Iñigo Núñez\nFecha: 21/10/2026";

/// Four pages of 200 by 300, the objects 3 to 6, turned 0, 90, 180 and 270 degrees, and an empty
/// field `Approval` in the second one.
fn four_pages() -> Vec<u8> {
    with_lock("")
}

fn with_lock(lock: &str) -> Vec<u8> {
    let page = |rotate: u16, annotations: &str| {
        format!("<< /Type /Page /Parent 2 0 R /Resources << >> /Rotate {rotate}{annotations} >>")
    };
    PdfBuilder::new("1.7")
        .object(
            1,
            "<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [7 0 R] >> >>",
        )
        .object(
            2,
            "<< /Type /Pages /Kids [3 0 R 4 0 R 5 0 R 6 0 R] /Count 4 /MediaBox [0 0 200 300] >>",
        )
        .object(3, &page(0, ""))
        .object(4, &page(90, " /Annots [7 0 R]"))
        .object(5, &page(180, " /Annots 8 0 R"))
        .object(6, &page(270, ""))
        .object(
            7,
            &format!(
                "<< /Type /Annot /Subtype /Widget /FT /Sig /T (Approval) /F 4 \
                 /Rect [10 20 110 70] /P 4 0 R {lock} >>"
            ),
        )
        .object(8, "[]")
        .table("/Root 1 0 R")
        .build()
}

fn place(page: usize) -> Place {
    Place::new(page, Rect::new(20.0, 100.0, 180.0, 160.0))
}

fn stamp(pages: &[usize]) -> Stamp {
    let places: Vec<Place> = pages.iter().copied().map(place).collect();
    Stamp::new(places).text(TEXT).rubric(read("jpeg/rgb.jpg"))
}

/// Shows the stamp in a new field in the first of these pages, and copies in the others.
fn in_new_field(pages: &[usize]) -> Options {
    Options::default().stamp(stamp(pages))
}

fn in_approval(pages: &[usize]) -> Options {
    in_new_field(pages).field("Approval")
}

fn characters(pdf: &[u8]) -> String {
    pdf.iter().map(|byte| char::from(*byte)).collect()
}

/// The newest object with this number.
fn object(pdf: &[u8], number: &str) -> String {
    let text = characters(pdf);
    let (_, found) = text.rsplit_once(&format!("\n{number} 0 obj\n")).unwrap();
    found.split_once("\nendobj").unwrap().0.to_owned()
}

/// The numbers of the objects of the revision after `pdf` that have `text`.
fn numbers(signed: &[u8], pdf: &[u8], text: &str) -> Vec<String> {
    assert!(signed.starts_with(pdf));
    let added = format!("\n{}", characters(&signed[pdf.len()..]));
    let objects = added.split("\nendobj").filter(|body| body.contains(text));
    objects
        .map(|body| {
            let (number, _) = body.split_once(" 0 obj\n").unwrap();
            number.trim().to_owned()
        })
        .collect()
}

/// What follows `key` in a dictionary, up to `end`.
fn value<'d>(dict: &'d str, key: &str, end: &str) -> &'d str {
    let (_, rest) = dict.split_once(key).unwrap_or_else(|| panic!("{dict}"));
    rest.split_once(end).unwrap().0
}

/// One copy in each of these pages, by its object, with all that the spec asks of it.
#[track_caller]
fn assert_copies(signed: &[u8], pdf: &[u8], pages: &[&str]) {
    let copies = numbers(signed, pdf, "/Subtype /Stamp");
    assert_eq!(copies.len(), pages.len());
    let mut names = Vec::new();
    for (copy, page) in copies.iter().zip(pages) {
        let dict = object(signed, copy);
        assert!(
            dict.starts_with("<< /Type /Annot /Subtype /Stamp "),
            "{dict}"
        );
        assert!(dict.contains(" /F 132 "), "{dict}");
        assert!(dict.contains(&format!(" /P {page} 0 R ")), "{dict}");
        assert!(dict.contains(" /Rect [20 100 180 160] "), "{dict}");
        assert!(!dict.contains("/V ") && !dict.contains("/FT "), "{dict}");
        names.push(value(&dict, "/NM (", ")").to_owned());
        let form = object(signed, value(&dict, "/AP << /N ", " "));
        assert!(form.contains("/Subtype /Form"), "{form}");
        let page = object(signed, page);
        let annotations = value(&page, "/Annots ", ">>");
        let annotations = match annotations.strip_suffix(" 0 R ") {
            Some(array) if !array.contains('[') => object(signed, array),
            _ => annotations.to_owned(),
        };
        assert!(annotations.contains(&format!("{copy} 0 R")), "{page}");
    }
    names.sort();
    names.dedup();
    assert_eq!(names.len(), pages.len(), "each copy has a name of its own");
}

fn error(pdf: &[u8], options: &Options) -> PdfError {
    match pending(pdf, "signer-rsa", RSA_SHA256, options) {
        Err(Error::Pdf(error)) => error,
        other => panic!("a PDF error expected, not {other:?}"),
    }
}

#[test]
fn a_new_field_is_in_the_first_page_listed_and_the_others_have_copies() {
    let pdf = four_pages();
    let signed = sign(&pdf, &in_new_field(&[2, 0, 1, 3]));

    let document = Document::open(&signed).unwrap();
    let fields = document.signature_fields();
    assert_eq!(fields.len(), 2);
    let signature = fields.iter().find(|field| field.signature().is_some());
    let signature = signature.unwrap();
    assert_eq!(signature.position().unwrap().unwrap().page(), 2);
    assert!(!signature.signature().unwrap().bytes_follow());
    assert_eq!(numbers(&signed, &pdf, "/Subtype /Widget").len(), 1);
    assert_copies(&signed, &pdf, &["3", "4", "6"]);
}

#[test]
fn an_existing_field_keeps_its_box_and_every_place_is_a_copy() {
    let pdf = four_pages();
    let signed = sign(&pdf, &in_approval(&[0, 2]));

    let document = Document::open(&signed).unwrap();
    let [field] = document.signature_fields() else {
        panic!("one field expected");
    };
    assert!(field.signature().is_some());
    let position = field.position().unwrap().unwrap();
    assert_eq!(position.page(), 1);
    assert_eq!(position.rect(), Rect::new(10.0, 20.0, 110.0, 70.0));
    assert!(object(&signed, "7").contains("/AP << /N "));
    assert_copies(&signed, &pdf, &["3", "5"]);
}

#[test]
fn each_copy_is_drawn_for_its_box_and_the_rotation_of_its_page() {
    let pdf = four_pages();
    let places = [
        place(0),
        Place::new(1, Rect::new(0.0, 0.0, 50.0, 80.0)),
        Place::new(2, Rect::new(0.0, 0.0, 70.0, 30.0)),
    ];
    let options = Options::default().stamp(Stamp::new(places).text("Ana"));
    let signed = sign(&pdf, &options);
    for (page, drawn) in [
        ("4", "/BBox [0 0 80 50] /Matrix [0 1 -1 0 50 0]"),
        ("5", "/BBox [0 0 70 30] /Matrix [-1 0 0 -1 70 30]"),
    ] {
        let copies = numbers(&signed, &pdf, "/Subtype /Stamp");
        let mut copies = copies.iter().map(|copy| object(&signed, copy));
        let copy = copies.find(|copy| copy.contains(&format!("/P {page} 0 R")));
        let form = object(&signed, value(&copy.unwrap(), "/AP << /N ", " "));
        assert!(form.contains(drawn), "{form}");
    }
}

#[test]
fn the_font_and_the_rubric_are_in_the_file_once() {
    let pdf = four_pages();
    for options in [in_new_field(&[0, 1, 2, 3]), in_approval(&[0, 2, 3])] {
        let signed = sign(&pdf, &options);
        assert_eq!(numbers(&signed, &pdf, "/Subtype /Form").len(), 4);
        assert_eq!(numbers(&signed, &pdf, "/Subtype /Image").len(), 1);
        assert_eq!(numbers(&signed, &pdf, "/BaseFont /Courier").len(), 1);
    }
}

#[test]
fn a_repeated_page_is_refused_that_of_the_existing_field_included() {
    let pdf = four_pages();
    for (options, page) in [
        (in_new_field(&[0, 0]), 0),
        (in_new_field(&[0, 2, 3, 2]), 2),
        (in_approval(&[3, 3]), 3),
        (in_approval(&[0, 1]), 1),
    ] {
        assert_eq!(error(&pdf, &options), PdfError::RepeatedStampPage(page));
    }
    assert_eq!(
        PdfError::RepeatedStampPage(2).to_string(),
        "stamp is more than once on the page with index 2"
    );
}

#[test]
fn a_copy_that_cannot_be_drawn_is_refused() {
    let pdf = four_pages();
    for existing in [false, true] {
        let options = |copy: Place| {
            let options = Options::default().stamp(Stamp::new([place(0), copy]).text("Ana"));
            if existing {
                options.field("Approval")
            } else {
                options
            }
        };
        let flat = Place::new(2, Rect::new(0.0, 0.0, 9.0, 0.0));
        assert_eq!(error(&pdf, &options(flat)), PdfError::EmptyStampBox(2));
        assert_eq!(error(&pdf, &options(place(4))), PdfError::PageNotFound(4));
    }
}

/// Two pages, the objects 3 and 4, a field in the object 5 and the array 6, which holds it.
fn sharing(fields: &str, first: &str, second: &str) -> Vec<u8> {
    let page = |annotations: &str| {
        format!("<< /Type /Page /Parent 2 0 R /Resources << >> /Annots {annotations} >>")
    };
    PdfBuilder::new("1.7")
        .object(
            1,
            &format!("<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields {fields} >> >>"),
        )
        .object(
            2,
            "<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 /MediaBox [0 0 200 300] >>",
        )
        .object(3, &page(first))
        .object(4, &page(second))
        .object(
            5,
            "<< /Type /Annot /Subtype /Widget /FT /Sig /T (Approval) /F 4 \
             /Rect [10 20 110 70] /P 4 0 R >>",
        )
        .object(6, "[5 0 R]")
        .table("/Root 1 0 R")
        .build()
}

/// The array in the entry `key` of a dictionary, in it or in the object 6.
fn array(pdf: &[u8], dict: &str, key: &str) -> String {
    let rest = dict.split_once(&format!("{key} ")).unwrap().1;
    if rest.starts_with("6 0 R") {
        return object(pdf, "6");
    }
    format!("{}]", rest.split_once(']').unwrap().0)
}

/// Signs, and gives the `/Fields`, the `/Annots` of both pages, the new widget and the copies.
fn shared_after(pdf: &[u8], options: &Options) -> ([String; 3], Vec<String>, Vec<String>) {
    let signed = sign(pdf, options);
    Document::open(&signed).unwrap();
    let arrays = [("1", "/Fields"), ("3", "/Annots"), ("4", "/Annots")];
    (
        arrays.map(|(number, key)| array(&signed, &object(&signed, number), key)),
        numbers(&signed, pdf, "/Rect [20 100 180 160] /P 3 0 R /V"),
        numbers(&signed, pdf, "/Subtype /Stamp"),
    )
}

#[test]
fn a_copy_does_not_enter_the_fields_of_a_form_that_shares_its_array() {
    let pdf = sharing("6 0 R", "[]", "6 0 R");
    let (arrays, widgets, copies) = shared_after(&pdf, &in_new_field(&[0, 1]));
    let (widget, copy) = (&widgets[0], &copies[0]);
    assert_eq!(
        arrays,
        [
            format!("[5 0 R {widget} 0 R]"),
            format!("[{widget} 0 R]"),
            format!("[5 0 R {copy} 0 R]"),
        ]
    );

    let pdf = sharing("6 0 R", "6 0 R", "[5 0 R]");
    let (arrays, _, copies) = shared_after(&pdf, &in_approval(&[0]));
    let copy = format!("[5 0 R {} 0 R]", copies[0]);
    assert_eq!(arrays, ["[5 0 R]", &copy, "[5 0 R]"]);
}

#[test]
fn a_stamp_shows_only_on_its_page_when_pages_share_their_array() {
    let pdf = sharing("[5 0 R]", "6 0 R", "6 0 R");
    let (arrays, widgets, copies) = shared_after(&pdf, &in_new_field(&[0, 1]));
    let with = |id: &str| format!("[5 0 R {id} 0 R]");
    let (widget, copy) = (with(&widgets[0]), with(&copies[0]));
    assert_eq!(arrays, [widget.clone(), widget, copy]);

    let (arrays, widgets, _) = shared_after(&pdf, &in_new_field(&[0]));
    let widget = with(&widgets[0]);
    assert_eq!(arrays, [widget.clone(), widget, "[5 0 R]".to_owned()]);
}

#[test]
fn a_new_field_does_not_show_on_another_page_that_shares_the_array_of_the_form() {
    for first in ["[5 0 R]", "6 0 R"] {
        let pdf = sharing("6 0 R", first, "6 0 R");
        let (arrays, widgets, _) = shared_after(&pdf, &in_new_field(&[0]));
        let widget = format!("[5 0 R {} 0 R]", widgets[0]);
        assert_eq!(arrays, [widget.clone(), widget, "[5 0 R]".to_owned()]);
    }
}

#[test]
fn a_certification_with_p_2_refuses_copies_and_one_with_p_3_allows_them() {
    let pdf = four_pages();
    let certified = |level| sign(&pdf, &Options::default().certify(level));
    let form_filling = certified(CertificationLevel::FormFilling);
    let annotations = certified(CertificationLevel::Annotations);

    for options in [in_new_field(&[0, 2]), in_approval(&[0])] {
        let refused = error(&form_filling, &options);
        assert_eq!(refused, PdfError::AnnotationsForbidden);
        sign(&annotations, &options);
    }
    for options in [in_new_field(&[0]), in_approval(&[])] {
        sign(&form_filling, &options);
    }
    assert_eq!(
        PdfError::AnnotationsForbidden.to_string(),
        "an earlier signature forbids new annotations, so the stamp cannot have copies"
    );
}

#[test]
fn the_lock_of_a_signed_field_with_p_2_refuses_copies() {
    for (permission, allowed) in [(2, false), (3, true)] {
        let lock = format!("/Lock << /Action /Include /Fields [(Other)] /P {permission} >>");
        let locked = sign(&with_lock(&lock), &Options::default().field("Approval"));
        sign(&locked, &in_new_field(&[0]));
        if allowed {
            sign(&locked, &in_new_field(&[0, 2]));
        } else {
            let refused = error(&locked, &in_new_field(&[0, 2]));
            assert_eq!(refused, PdfError::AnnotationsForbidden);
        }
    }
}

#[test]
fn a_signature_that_certifies_may_carry_copies() {
    let pdf = four_pages();
    for level in [
        CertificationLevel::NoChanges,
        CertificationLevel::FormFilling,
        CertificationLevel::Annotations,
    ] {
        let signed = sign(&pdf, &in_new_field(&[0, 2]).certify(level));
        assert_eq!(
            Document::open(&signed).unwrap().certification(),
            Some(level)
        );
        assert_copies(&signed, &pdf, &["5"]);
    }
}

/// Signs a PDF of `tests/permissions` as its user, who may do anything there.
fn sign_encrypted(pdf: &[u8], options: &Options) -> Vec<u8> {
    let time = SigningTime::from_unix_seconds(SIGNING_TIME).unwrap();
    let certificate = common::certificate("signer-rsa");
    let document = Document::open_with_password(pdf, "user").unwrap();
    let rng = &mut SeededRng::new(1);
    let pending = document.sign(&certificate, RSA_SHA256, time, options, rng);
    complete(pending.unwrap(), "signer-rsa", RSA_SHA256)
}

#[test]
fn the_text_and_the_name_of_a_copy_are_encrypted_in_an_encrypted_pdf() {
    let count = |bytes: &[u8], text: &str| characters(bytes).matches(text).count();
    for revision in [2, 3, 4, 6] {
        let pdf = read(&format!("permissions/r{revision}-46-two-pages.pdf"));
        for options in [in_new_field(&[0, 1]), in_approval(&[1])] {
            let signed = sign_encrypted(&pdf, &options);
            Document::open_with_password(&signed, "owner").unwrap();
            let added = &signed[pdf.len()..];
            assert_eq!(count(added, "/Subtype /Stamp"), 1);
            assert_eq!(count(added, "/NM "), 1);
            for text in ["rades-", &common::hex(b"rades-"), "Firmado por"] {
                assert_eq!(count(added, text), 0, "r{revision}: {text}");
            }
        }
    }
}

#[test]
fn every_stamp_with_copies_matches_its_golden_vector() {
    let pdf = four_pages();
    let new_field = sign(&pdf, &in_new_field(&[0, 1, 2, 3]));
    assert_golden("pades-copies/new-field.pdf", &new_field);
    let existing = sign(&pdf, &in_approval(&[0, 2, 3]));
    assert_golden("pades-copies/existing-field.pdf", &existing);
    // Below the stamps of the first signature: DSS warns of annotations that overlap.
    let below = [0, 2, 3].map(|page| Place::new(page, Rect::new(20.0, 10.0, 180.0, 70.0)));
    let below = Options::default().stamp(Stamp::new(below).text(TEXT));
    let below = below.field("Approval");
    let second = sign_with(&new_field, "signer-ecdsa", ECDSA, &below);
    assert_golden("pades-copies/new-field-then-existing-field.pdf", &second);

    let encrypted = read("permissions/r6-46-two-pages.pdf");
    let signed = sign_encrypted(&encrypted, &in_approval(&[1]));
    assert_golden("pades-copies/encrypted-existing-field.pdf", &signed);

    for (p, level) in [
        (1, CertificationLevel::NoChanges),
        (2, CertificationLevel::FormFilling),
        (3, CertificationLevel::Annotations),
    ] {
        let certified = sign(&pdf, &in_new_field(&[0, 1, 2, 3]).certify(level));
        assert_golden(&format!("pades-copies/certified-{p}.pdf"), &certified);
        if level == CertificationLevel::Annotations {
            let second = sign_with(&certified, "signer-ecdsa", ECDSA, &below);
            assert_golden("pades-copies/certified-3-then-copies.pdf", &second);
        }
    }
}

#[test]
fn a_tampered_copy_matches_its_golden_vector() {
    let signed = sign(&four_pages(), &in_new_field(&[0, 2]));
    let copy = numbers(&signed, &four_pages(), "/Subtype /Stamp");
    let name = format!("/NM ({})", value(&object(&signed, &copy[0]), "/NM (", ")"));
    let other = name.replace("rades", "radez");
    let tampered = replace(&signed, &name, &other);
    assert_golden("pades-copies/new-field-tampered-copy.pdf", &tampered);
}
