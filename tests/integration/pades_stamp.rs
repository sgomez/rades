//! Visible signatures with a text: the stamp in a new field and how it is drawn.

use crate::common;

use common::assert_golden;
use common::pades::{RSA_SHA256, pending, sign};
use common::pdf::{PdfBuilder, replace};
use rades::Error;
use rades::pades::{CertificationLevel, Document, Font, Options, PdfError, Place, Rect, Stamp};

/// Two pages of 200 by 300, which turn by the `/Rotate` of the tree.
fn turned(rotate: u16) -> Vec<u8> {
    let page = "<< /Type /Page /Parent 2 0 R /Resources << >> >>";
    let tree = format!(
        "<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 /MediaBox [0 0 200 300] /Rotate {rotate} >>"
    );
    PdfBuilder::new("1.7")
        .object(1, "<< /Type /Catalog /Pages 2 0 R >>")
        .object(2, &tree)
        .object(3, page)
        .object(4, page)
        .table("/Root 1 0 R")
        .build()
}

fn at(page: usize, [left, bottom, right, top]: [f64; 4]) -> Stamp {
    Stamp::new([Place::new(page, Rect::new(left, bottom, right, top))])
}

fn visible(stamp: Stamp) -> Options {
    Options::default().stamp(stamp)
}

/// The object after `marker`, up to its `endobj`, with the bytes as characters.
fn object(pdf: &[u8], marker: &str) -> String {
    let text: String = pdf.iter().map(|byte| char::from(*byte)).collect();
    let (_, found) = text.rsplit_once(marker).expect(marker);
    found.split_once("\nendobj").unwrap().0.to_owned()
}

/// The dictionary and the content of the appearance of the only stamp.
fn appearance(pdf: &[u8]) -> (String, String) {
    let widget = object(pdf, "/Subtype /Widget");
    let (_, states) = widget.split_once("/AP << ").expect("an appearance");
    let (_, reference) = states.split_once("/N ").expect("a normal appearance");
    let (number, _) = reference.split_once(' ').unwrap();
    let form = object(pdf, &format!("\n{number} 0 obj\n"));
    let (dict, content) = form.split_once("\nstream\n").unwrap();
    let content = content.strip_suffix("\nendstream").unwrap();
    assert!(
        dict.contains(&format!("/Length {} ", content.len())),
        "{dict}"
    );
    (dict.to_owned(), content.to_owned())
}

/// The content that draws `text` in a box this wide and high.
fn drawn(text: &str, width: f64, height: f64) -> String {
    let stamp = at(0, [0.0, 0.0, width, height]).text(text);
    appearance(&sign(&turned(0), &visible(stamp))).1
}

fn refused(pdf: &[u8], options: &Options) -> Error {
    pending(pdf, "signer-rsa", RSA_SHA256, options)
        .err()
        .unwrap()
}

#[test]
fn the_text_is_in_the_widget_of_a_new_field_on_the_page_given() {
    let stamp = at(1, [180.0, 160.5, 20.0, 100.0]).text("Signed by\nTest Signer");
    let signed = sign(&turned(0), &visible(stamp));

    let document = Document::open(&signed).unwrap();
    let field = &document.signature_fields()[0];
    let position = field.position().unwrap().unwrap();
    assert_eq!(position.page(), 1);
    assert_eq!(position.rect(), Rect::new(20.0, 100.0, 180.0, 160.5));
    assert!(field.signature().unwrap().is_pades_baseline());

    let widget = object(&signed, "/Subtype /Widget");
    assert!(widget.contains("/T (Signature1) /F 132 /Rect [20 100 180 160.5] /P 4 0 R"));
    let (dict, content) = appearance(&signed);
    assert!(
        dict.starts_with(
            "<< /Type /XObject /Subtype /Form /BBox [0 0 160 60.5] /Matrix [1 0 0 1 0 0]"
        ),
        "{dict}"
    );
    assert_eq!(
        content,
        "BT\n0 g\n/F 12 Tf\n13.8 TL\n2 48.3 Td\n(Signed by) Tj T*\n(Test Signer) Tj T*\nET"
    );
}

#[test]
fn the_font_is_courier_not_embedded() {
    let stamp = at(0, [0.0, 0.0, 100.0, 50.0]).text("Ana");
    let by_default = sign(&turned(0), &visible(stamp.clone()));
    let (dict, _) = appearance(&by_default);
    let (_, font) = dict.split_once("/Font << /F ").unwrap();
    let (number, _) = font.split_once(' ').unwrap();
    assert_eq!(
        object(&by_default, &format!("\n{number} 0 obj\n")),
        "<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>"
    );
    assert_eq!(
        sign(&turned(0), &visible(stamp.font(Font::Courier))),
        by_default
    );
}

#[test]
fn the_appearance_is_turned_back_on_a_turned_page() {
    for (rotate, bounds, matrix, baseline) in [
        (0, "0 0 160 60", "1 0 0 1 0 0", "2 47.8"),
        (90, "0 0 60 160", "0 1 -1 0 160 0", "2 147.8"),
        (180, "0 0 160 60", "-1 0 0 -1 160 60", "2 47.8"),
        (270, "0 0 60 160", "0 -1 1 0 0 60", "2 147.8"),
    ] {
        let stamp = at(0, [20.0, 100.0, 180.0, 160.0]).text("Ana");
        let signed = sign(&turned(rotate), &visible(stamp));
        assert!(object(&signed, "/Subtype /Widget").contains("/Rect [20 100 180 160]"));
        let (dict, content) = appearance(&signed);
        let expected = format!("/BBox [{bounds}] /Matrix [{matrix}]");
        assert!(dict.contains(&expected), "{rotate}: {dict}");
        assert!(content.contains(&format!("\n{baseline} Td\n")), "{content}");
    }
}

#[test]
fn a_text_without_size_fits_its_box_from_12_points_to_5() {
    // Ten characters are 72 points wide at 12, and 30 at 5, between margins of 2.
    for (width, size) in [(500.0, "12"), (76.0, "12"), (75.9, "11.75"), (34.0, "5")] {
        let content = drawn("0123456789", width, 100.0);
        assert!(content.contains(&format!("\n/F {size} Tf\n")), "{content}");
        assert!(content.contains("(0123456789) Tj"), "{content}");
    }
    let broken = drawn("0123456789", 33.9, 100.0);
    assert!(
        broken.contains("\n/F 12 Tf\n") && broken.contains("(0123) Tj T*\n(4567) Tj T*\n(89)"),
        "{broken}"
    );
    let cut = drawn("one two three", 19.0, 15.5);
    assert!(
        cut.ends_with("\n/F 5 Tf\n5.75 TL\n2 9.25 Td\n(one) Tj T*\n(two) Tj T*\nET"),
        "{cut}"
    );
}

#[test]
fn a_fixed_size_is_never_changed() {
    for (size, written) in [(3.0, "3"), (9.123_456, "9.123456"), (80.0, "80")] {
        let stamp = at(0, [0.0, 0.0, 50.0, 50.0]).text("Test Signer");
        let signed = sign(&turned(0), &visible(stamp.font_size(size)));
        let (_, content) = appearance(&signed);
        assert!(
            content.contains(&format!("\n/F {written} Tf\n")),
            "{content}"
        );
    }
}

#[test]
fn characters_take_their_win_ansi_code_or_a_question_mark() {
    for (text, written) in [
        ("áñÜ €", "<e1f1dc2080>"),
        ("“a” ‘b’ „", "<936194209162922084>"),
        ("Žž Œœ Ÿ – — … •", "<8e9e208c9c209f2096209720852095>"),
        // Decomposed, as macOS writes file names, and scripts that the encoding lacks.
        ("n\u{303} 中 ﬁ \u{81}.", "(n? ? ? ?.)"),
        ("a (b) \\", "(a \\(b\\) \\\\)"),
        ("a\tb", "(a b)"),
    ] {
        let content = drawn(text, 500.0, 50.0);
        assert!(
            content.contains(&format!("\n{written} Tj")),
            "{text}: {content}"
        );
    }
}

#[test]
fn a_stamp_that_cannot_be_drawn_is_refused_before_any_data_to_sign() {
    let area = [10.0, 10.0, 110.0, 60.0];
    let boxed = |corners: [f64; 4]| at(0, corners).text("Ana");
    let infinite = f64::INFINITY;
    for (stamp, error, message) in [
        (
            Stamp::new([]).text("Ana"),
            PdfError::NoStampPlace,
            "stamp has no place on any page",
        ),
        (
            at(2, area).text("Ana"),
            PdfError::PageNotFound(2),
            "pdf has no page with index 2",
        ),
        (
            boxed([10.0, 10.0, 10.0, 60.0]),
            PdfError::EmptyStampBox(0),
            "box of the stamp on the page with index 0 has no area",
        ),
        (
            boxed([10.0, 60.0, 110.0, 60.000_01]),
            PdfError::EmptyStampBox(0),
            "box of the stamp on the page with index 0 has no area",
        ),
        (
            boxed([0.0, 0.0, infinite, 60.0]),
            PdfError::EmptyStampBox(0),
            "box of the stamp on the page with index 0 has no area",
        ),
        (
            boxed([f64::NAN, 0.0, 10.0, 60.0]),
            PdfError::EmptyStampBox(0),
            "box of the stamp on the page with index 0 has no area",
        ),
        (
            at(0, area),
            PdfError::EmptyStamp,
            "stamp has nothing to show",
        ),
        (
            at(0, area).text(" \t\r\n\u{a0}"),
            PdfError::EmptyStamp,
            "stamp has nothing to show",
        ),
    ] {
        assert_eq!(error.to_string(), message);
        assert_eq!(
            refused(&turned(0), &visible(stamp.clone())),
            error.into(),
            "{stamp:?}"
        );
    }
    for size in [0.0, -12.0, f64::NAN, infinite, 1e39] {
        let stamp = boxed(area).font_size(size);
        let error = PdfError::InvalidFontSize;
        assert_eq!(refused(&turned(0), &visible(stamp)), error.into(), "{size}");
    }
}

const EMPTY_FIELD: &str = "<< /Type /Annot /Subtype /Widget /FT /Sig /T (Approval) /F 4 \
                           /Rect [10 20 110 70] /P 3 0 R /MK << /BC [0] >> >>";

/// A one-page PDF of 200 by 200, turned `rotate`, with these field objects from number 4: the first
/// is the only one in `/Fields` and the last, the widget, the only one in `/Annots`.
fn with_field(rotate: u16, fields: &[&str]) -> Vec<u8> {
    let page = format!(
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Rotate {rotate} \
         /Resources << >> /Annots [{} 0 R] >>",
        fields.len() + 3
    );
    let mut pdf = PdfBuilder::new("1.7")
        .object(
            1,
            "<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [4 0 R] >> >>",
        )
        .object(2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>")
        .object(3, &page);
    for (number, field) in (4..).zip(fields) {
        pdf = pdf.object(number, field);
    }
    pdf.table("/Root 1 0 R").build()
}

fn into_field(pdf: &[u8], stamp: Stamp) -> Vec<u8> {
    sign(pdf, &visible(stamp).field("Approval"))
}

#[test]
fn a_stamp_in_an_existing_field_takes_its_box_and_changes_only_its_appearance() {
    let pdf = with_field(0, &[EMPTY_FIELD]);
    let signed = into_field(&pdf, Stamp::new([]).text("Ana"));

    assert!(signed.starts_with(&pdf));
    let widget = object(&signed, "/Subtype /Widget");
    assert!(
        widget.contains("/Rect [10 20 110 70] /P 3 0 R /MK << /BC [0] >>"),
        "{widget}"
    );
    assert!(widget.contains("/AP << /N "), "{widget}");
    assert!(widget.contains("/V "), "{widget}");
    let (dict, content) = appearance(&signed);
    assert!(dict.contains("/BBox [0 0 100 50]"), "{dict}");
    assert!(content.contains("(Ana) Tj"), "{content}");
    let document = Document::open(&signed).unwrap();
    assert!(document.signature_fields()[0].signature().is_some());
}

#[test]
fn a_widget_that_is_a_kid_gets_the_appearance_and_the_field_does_not() {
    let field = "<< /FT /Sig /T (Approval) /Kids [5 0 R] >>";
    let widget = "<< /Type /Annot /Subtype /Widget /F 4 /Parent 4 0 R \
                  /Rect [10 20 110 70] /P 3 0 R >>";
    let pdf = with_field(0, &[field, widget]);
    let signed = into_field(&pdf, Stamp::new([]).text("Ana"));

    let revision = String::from_utf8_lossy(&signed[pdf.len()..]).into_owned();
    let (_, widget) = revision.split_once("5 0 obj\n").unwrap();
    assert!(widget.starts_with("<< "), "{revision}");
    assert!(
        widget
            .split("endobj")
            .next()
            .unwrap()
            .contains("/AP << /N ")
    );
    let (field, _) = revision.split_once("5 0 obj\n").unwrap();
    assert!(!field.contains("/AP"), "{field}");
    assert!(appearance(&signed).0.contains("/BBox [0 0 100 50]"));
}

#[test]
fn a_stamp_replaces_the_normal_appearance_of_a_field_and_keeps_the_others() {
    let field = "<< /FT /Sig /T (Approval) /Kids [6 0 R] >>";
    let old = "<< /Type /XObject /Subtype /Form /BBox [0 0 100 50] /Length 0 >>\n\
               stream\n\nendstream";
    let widget = "<< /Type /Annot /Subtype /Widget /F 4 /Parent 4 0 R /Rect [10 20 110 70] \
                  /P 3 0 R /AP << /N 5 0 R /D 5 0 R >> >>";
    let pdf = with_field(0, &[field, old, widget]);
    let signed = into_field(&pdf, Stamp::new([]).text("Ana"));

    assert!(appearance(&signed).1.contains("(Ana) Tj"));
    let widget = object(&signed, "/Subtype /Widget");
    assert!(widget.contains("/AP << /D 5 0 R /N "), "{widget}");
}

#[test]
fn a_stamp_in_a_field_of_a_turned_page_is_turned_back() {
    for (rotate, bounds) in [(90, "0 0 50 100"), (180, "0 0 100 50"), (270, "0 0 50 100")] {
        let pdf = with_field(rotate, &[EMPTY_FIELD]);
        let signed = into_field(&pdf, Stamp::new([]).text("Ana"));
        let dict = appearance(&signed).0;
        assert!(
            dict.contains(&format!("/BBox [{bounds}]")),
            "{rotate}: {dict}"
        );
    }
}

#[test]
fn a_field_without_a_box_or_area_is_refused_only_if_there_is_a_stamp() {
    let stamp = || visible(Stamp::new([]).text("Ana")).field("Approval");
    let no_box = "<< /Type /Annot /Subtype /Widget /FT /Sig /T (Approval) /F 4 /P 3 0 R >>";
    let flat = EMPTY_FIELD.replace("[10 20 110 70]", "[10 20 10 70]");
    for (field, error) in [
        (no_box, PdfError::FieldWithoutBox("Approval".into())),
        (flat.as_str(), PdfError::EmptyStampBox(0)),
    ] {
        let pdf = with_field(0, &[field]);
        assert_eq!(refused(&pdf, &stamp()), error.into());
        sign(&pdf, &Options::default().field("Approval"));
    }
}

#[test]
fn an_empty_stamp_is_refused_in_an_existing_field_too() {
    let pdf = with_field(0, &[EMPTY_FIELD]);
    let options = visible(Stamp::new([])).field("Approval");
    assert_eq!(refused(&pdf, &options), PdfError::EmptyStamp.into());
}

#[test]
fn a_stamp_goes_in_a_field_of_a_pdf_certified_with_p_2() {
    let pdf = with_field(0, &[EMPTY_FIELD]);
    let certified = sign(
        &pdf,
        &Options::default().certify(CertificationLevel::FormFilling),
    );
    let signed = into_field(&certified, Stamp::new([]).text("Ana"));
    assert!(signed.starts_with(&certified));
    let document = Document::open(&signed).unwrap();
    assert!(
        document
            .signature_fields()
            .iter()
            .all(|field| field.signature().is_some())
    );
    assert_eq!(document.signature_fields().len(), 2);
}

#[test]
fn a_stamp_in_an_existing_field_matches_its_golden_vector() {
    let kid = "<< /Type /Annot /Subtype /Widget /F 4 /Parent 4 0 R \
               /Rect [10 20 110 70] /P 3 0 R >>";
    for rotate in [0, 90, 180, 270] {
        let signed = into_field(
            &with_field(rotate, &[EMPTY_FIELD]),
            Stamp::new([]).text("Ana"),
        );
        assert_golden(&format!("pades/bb-stamp-field-{rotate}.pdf"), &signed);
    }
    let parent = "<< /FT /Sig /T (Approval) /Kids [5 0 R] >>";
    let signed = into_field(&with_field(0, &[parent, kid]), Stamp::new([]).text("Ana"));
    assert_golden("pades/bb-stamp-field-kid.pdf", &signed);
}

#[test]
fn the_page_lists_the_widget_that_carries_the_appearance() {
    let parent = "<< /FT /Sig /T (Approval) /Kids [5 0 R] >>";
    let kid = "<< /Type /Annot /Subtype /Widget /F 4 /Parent 4 0 R \
               /Rect [10 20 110 70] /P 3 0 R >>";
    let signed = into_field(&with_field(0, &[parent, kid]), Stamp::new([]).text("Ana"));

    let text: String = signed.iter().map(|byte| char::from(*byte)).collect();
    let (before, _) = text.rsplit_once("/AP << /N ").unwrap();
    let (head, _) = before.rsplit_once(" 0 obj\n").unwrap();
    let widget = head.rsplit_once('\n').map_or(head, |(_, number)| number);
    let page = object(&signed, "/Type /Page /Parent");
    assert!(page.contains(&format!("/Annots [{widget} 0 R]")), "{page}");
}

#[test]
fn a_field_stamp_with_its_appearance_tampered_matches_its_golden_vector() {
    let signed = into_field(
        &with_field(0, &[EMPTY_FIELD]),
        Stamp::new([]).text("Approved"),
    );
    let tampered = replace(&signed, "(Approved) Tj", "(Approver) Tj");
    assert_golden("pades/bb-stamp-field-tampered-appearance.pdf", &tampered);
}

#[test]
fn every_stamp_matches_its_golden_vector() {
    let text = "Firmado por: Iñigo Núñez Ávila\nFecha: 21/10/2026\n“Visto bueno” – 100 €";
    for rotate in [0, 90, 180, 270] {
        let stamp = at(1, [20.0, 30.0, 180.0, 110.0]).text(text);
        let signed = sign(&turned(rotate), &visible(stamp));
        assert_golden(&format!("pades/bb-stamp-{rotate}.pdf"), &signed);
    }
    let small = [20.0, 30.0, 70.0, 60.0];
    for (name, stamp) in [
        ("cut", at(0, small).text(text)),
        ("fixed", at(0, small).text(text).font_size(8.5)),
        ("word", at(0, small).text("0123456789ABCDEFGHIJ")),
    ] {
        let signed = sign(&turned(0), &visible(stamp));
        assert_golden(&format!("pades/bb-stamp-{name}.pdf"), &signed);
    }
}

#[test]
fn a_copy_with_its_appearance_tampered_matches_its_golden_vector() {
    let stamp = at(0, [20.0, 30.0, 180.0, 110.0]).text("Approved");
    let signed = sign(&turned(0), &visible(stamp));
    let tampered = replace(&signed, "(Approved) Tj", "(Approver) Tj");
    assert_golden("pades/bb-stamp-tampered-appearance.pdf", &tampered);
}
