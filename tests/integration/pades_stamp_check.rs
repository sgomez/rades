//! What a stamp would show and what signing would refuse, asked before the PIN.

use crate::common;

use common::pades::{RSA_SHA256, pending, sign};
use common::pdf::PdfBuilder;
use rades::Error;
use rades::pades::{
    CertificationLevel, Document, Options, PdfError, Place, Rect, Stamp, StampWarning,
};

/// Two pages of 200 by 300, the second one turned 90 degrees, and an empty field `Approval` in it.
fn pdf() -> Vec<u8> {
    with_field("")
}

/// The same, with these entries in the field.
fn with_field(entries: &str) -> Vec<u8> {
    PdfBuilder::new("1.7")
        .object(
            1,
            "<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [5 0 R] >> >>",
        )
        .object(
            2,
            "<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 /MediaBox [0 0 200 300] >>",
        )
        .object(3, "<< /Type /Page /Parent 2 0 R /Resources << >> >>")
        .object(
            4,
            "<< /Type /Page /Parent 2 0 R /Resources << >> /Rotate 90 /Annots [5 0 R] >>",
        )
        .object(
            5,
            &format!(
                "<< /Type /Annot /Subtype /Widget /FT /Sig /T (Approval) /F 4 \
                 /Rect [10 20 110 70] /P 4 0 R {entries} >>"
            ),
        )
        .table("/Root 1 0 R")
        .build()
}

fn inside(page: usize) -> Place {
    Place::new(page, Rect::new(20.0, 100.0, 180.0, 160.0))
}

fn check(stamp: &Stamp, field: Option<&str>) -> Result<Vec<StampWarning>, Error> {
    Document::open(&pdf()).unwrap().check_stamp(stamp, field)
}

fn options(stamp: Stamp, field: Option<&str>) -> Options {
    let options = Options::default().stamp(stamp);
    match field {
        Some(name) => options.field(name),
        None => options,
    }
}

#[test]
fn a_stamp_that_fits_has_no_warnings() {
    let stamp = Stamp::new([inside(0), inside(1)]).text("Ana Pérez");
    assert_eq!(check(&stamp, None), Ok(vec![]));
}

#[test]
fn boxes_outside_their_page_are_reported_and_signed_as_asked() {
    let partly = Place::new(0, Rect::new(150.0, 100.0, 250.0, 160.0));
    let wholly = Place::new(1, Rect::new(300.0, 400.0, 350.0, 450.0));
    let stamp = Stamp::new([partly, wholly]).text("Ana");
    assert_eq!(
        check(&stamp, None),
        Ok(vec![
            StampWarning::PartlyOutsidePage { page: 0 },
            StampWarning::OutsidePage { page: 1 },
        ])
    );

    let signed = sign(&pdf(), &options(stamp, None));
    let text: String = signed.iter().map(|byte| char::from(*byte)).collect();
    assert!(text.contains("/Rect [150 100 250 160]"));
    assert!(text.contains("/Rect [300 400 350 450]"));
}

#[test]
fn a_box_is_judged_against_what_is_seen_of_its_page() {
    let pdf = PdfBuilder::new("1.7")
        .object(1, "<< /Type /Catalog /Pages 2 0 R >>")
        .object(
            2,
            "<< /Type /Pages /Kids [3 0 R] /Count 1 /MediaBox [0 0 200 300] /CropBox [50 50 150 150] >>",
        )
        .object(3, "<< /Type /Page /Parent 2 0 R /Resources << >> >>")
        .table("/Root 1 0 R")
        .build();
    let stamp = Stamp::new([Place::new(0, Rect::new(20.0, 100.0, 120.0, 140.0))]).text("Ana");
    let found = Document::open(&pdf).unwrap().check_stamp(&stamp, None);
    assert_eq!(found, Ok(vec![StampWarning::PartlyOutsidePage { page: 0 }]));
}

#[test]
fn characters_drawn_as_a_question_mark_are_reported_once() {
    let decomposed = "Jose\u{301} 日本 日 ñ € ?";
    let stamp = Stamp::new([inside(0)]).text(decomposed);
    assert_eq!(
        check(&stamp, None),
        Ok(vec![StampWarning::MissingCharacters(vec![
            '\u{301}', '日', '本'
        ])])
    );
}

#[test]
fn text_that_does_not_fit_is_reported_and_signed_cut() {
    let long = "Firmado digitalmente por una persona con un nombre muy largo \
                en una fecha y una hora que no caben en el recuadro";
    let small = Place::new(0, Rect::new(20.0, 100.0, 80.0, 120.0));
    let stamp = Stamp::new([small, inside(1)]).text(long);
    assert_eq!(
        check(&stamp, None),
        Ok(vec![StampWarning::TextCut { page: 0 }])
    );
    sign(&pdf(), &options(stamp, None));

    let fixed = Stamp::new([inside(0)]).text("Ana").font_size(60.0);
    assert_eq!(
        check(&fixed, None),
        Ok(vec![StampWarning::TextCut { page: 0 }])
    );
}

#[test]
fn a_box_is_drawn_turned_back_on_a_turned_page() {
    // The field is 100 by 50 on a page turned 90 degrees, so its text has 50 by 100.
    let lines = "a\n".repeat(12);
    let in_field = Stamp::new([]).text(&lines);
    assert_eq!(check(&in_field, Some("Approval")), Ok(vec![]));

    let box_of_field = Place::new(0, Rect::new(10.0, 20.0, 110.0, 70.0));
    let upright = Stamp::new([box_of_field]).text(&lines);
    assert_eq!(
        check(&upright, None),
        Ok(vec![StampWarning::TextCut { page: 0 }])
    );
}

#[test]
fn a_rubric_alone_has_no_text_to_cut() {
    let jpeg = common::read("jpeg/rgb.jpg");
    let tiny = Place::new(0, Rect::new(20.0, 100.0, 24.0, 104.0));
    assert_eq!(check(&Stamp::new([tiny]).rubric(jpeg), None), Ok(vec![]));
}

#[test]
fn what_phase_1_refuses_is_the_same_error() {
    let jpeg = common::read("jpeg/rgb.jpg");
    let empty_box = Place::new(0, Rect::new(10.0, 10.0, 10.0, 50.0));
    let cases = [
        (Stamp::new([]).text("Ana"), None),
        (Stamp::new([inside(5)]).text("Ana"), None),
        (Stamp::new([inside(0), inside(0)]).text("Ana"), None),
        (Stamp::new([empty_box]).text("Ana"), None),
        (Stamp::new([inside(0)]), None),
        (Stamp::new([inside(0)]).text("Ana").font_size(0.0), None),
        (Stamp::new([inside(0)]).rubric(b"no jpeg".to_vec()), None),
        (Stamp::new([inside(0)]).rubric(jpeg), Some("Nowhere")),
        (Stamp::new([inside(1)]).text("Ana"), Some("Approval")),
        (Stamp::new([inside(0)]).text("Ana"), Some("Approval")),
    ];
    for (stamp, field) in cases {
        let signing = pending(
            &pdf(),
            "signer-rsa",
            RSA_SHA256,
            &options(stamp.clone(), field),
        );
        let Err(refused) = signing else {
            // Signing is fine: the query must not refuse it.
            assert!(check(&stamp, field).is_ok(), "{stamp:?} in {field:?}");
            continue;
        };
        assert_eq!(check(&stamp, field), Err(refused), "{stamp:?} in {field:?}");
    }
}

#[test]
fn what_phase_1_refuses_of_the_field_is_the_same_error() {
    let unknown = |entry: &str| PdfError::SeedValueUnknown(entry.to_owned());
    let not_met = |entry: &str| PdfError::SeedValueNotMet(entry.to_owned());
    for (entries, error) in [
        ("/SV << /Cert << /Ff 1 >> >>", unknown("/Cert")),
        ("/SV << /Ff 256 >>", unknown("/Ff bit 9")),
        ("/SV << /Filter /Other /Ff 1 >>", not_met("/Filter")),
        ("/SV << /TimeStamp << /Ff 1 >> >>", not_met("/TimeStamp")),
        ("/SV 5", PdfError::InvalidEntry("/SV")),
        (
            "/SV << /Reason 5 /Ff 8 >>",
            PdfError::InvalidEntry("/Reason"),
        ),
        (
            "/SV << /DigestMethod 5 /Ff 64 >>",
            PdfError::InvalidEntry("a seed value"),
        ),
        ("/SV << /MDP 5 >>", PdfError::InvalidEntry("/MDP")),
        ("/SV << /MDP << /P /No >> >>", PdfError::InvalidEntry("/P")),
        (
            "/Lock << /Action /Bogus >>",
            PdfError::InvalidEntry("/Action"),
        ),
        (
            "/Lock << /Action /Include >>",
            PdfError::MissingEntry("/Fields"),
        ),
        ("/Lock 5", PdfError::InvalidEntry("/Lock")),
        ("/AP 5", PdfError::InvalidEntry("/AP")),
    ] {
        let pdf = with_field(entries);
        assert_refused(&pdf, error, entries);
    }
}

#[test]
fn the_appearances_of_a_widget_that_is_a_kid_are_checked() {
    let pdf = PdfBuilder::new("1.7")
        .object(
            1,
            "<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [4 0 R] >> >>",
        )
        .object(
            2,
            "<< /Type /Pages /Kids [3 0 R] /Count 1 /MediaBox [0 0 200 300] >>",
        )
        .object(3, "<< /Type /Page /Parent 2 0 R /Annots [5 0 R] >>")
        .object(4, "<< /FT /Sig /T (Approval) /Kids [5 0 R] >>")
        .object(
            5,
            "<< /Type /Annot /Subtype /Widget /Parent 4 0 R /Rect [10 20 110 70] /P 3 0 R /AP 5 >>",
        )
        .table("/Root 1 0 R")
        .build();
    assert_refused(&pdf, PdfError::InvalidEntry("/AP"), "a kid");
}

#[track_caller]
fn assert_refused(pdf: &[u8], error: PdfError, case: &str) {
    let stamp = Stamp::new([]).text("Ana");
    let found = Document::open(pdf)
        .unwrap()
        .check_stamp(&stamp, Some("Approval"));
    let options = options(stamp, Some("Approval"));
    let signing = pending(pdf, "signer-rsa", RSA_SHA256, &options);
    assert_eq!(signing.unwrap_err(), Error::Pdf(error.clone()), "{case}");
    assert_eq!(found, Err(Error::Pdf(error)), "{case}");
}

#[test]
fn seed_values_that_depend_on_the_options_are_left_out() {
    for seed in [
        "/Reason [(Approved)] /Ff 8",
        "/DigestMethod [/SHA512] /Ff 64",
        "/MDP << /P 2 >>",
    ] {
        let pdf = with_field(&format!("/SV << {seed} >>"));
        let document = Document::open(&pdf).unwrap();
        let stamp = Stamp::new([]).text("Ana");
        let found = document.check_stamp(&stamp, Some("Approval"));
        assert_eq!(found, Ok(vec![]), "{seed}");
    }
}

#[test]
fn a_certification_that_forbids_copies_is_an_error_of_the_query() {
    let certified = sign(
        &pdf(),
        &Options::default().certify(CertificationLevel::FormFilling),
    );
    let document = Document::open(&certified).unwrap();
    let stamp = Stamp::new([inside(0), inside(1)]).text("Ana");
    assert_eq!(
        document.check_stamp(&stamp, None),
        Err(Error::Pdf(PdfError::AnnotationsForbidden))
    );
}

#[test]
fn a_box_past_any_one_side_of_the_page_is_outside_it() {
    let sides = [
        ("left", Rect::new(-50.0, 100.0, 0.0, 160.0)),
        ("right", Rect::new(200.0, 100.0, 250.0, 160.0)),
        ("bottom", Rect::new(20.0, -50.0, 100.0, 0.0)),
        ("top", Rect::new(20.0, 300.0, 100.0, 350.0)),
    ];
    for (side, rect) in sides {
        let stamp = Stamp::new([Place::new(0, rect)]).text("Ana");
        assert_eq!(
            check(&stamp, None),
            Ok(vec![StampWarning::OutsidePage { page: 0 }]),
            "{side}"
        );
    }
}

#[test]
fn text_in_a_box_narrower_than_a_character_is_cut() {
    let narrow = Place::new(0, Rect::new(20.0, 100.0, 28.0, 160.0));
    let stamp = Stamp::new([narrow]).text("A").font_size(10.0);
    assert_eq!(
        check(&stamp, None),
        Ok(vec![StampWarning::TextCut { page: 0 }])
    );
}

#[test]
fn a_corner_that_rounds_to_minus_zero_is_written_as_zero() {
    let corner = Place::new(0, Rect::new(-0.00001, 100.0, 180.0, 160.0));
    let signed = sign(&pdf(), &options(Stamp::new([corner]).text("Ana"), None));
    let text: String = signed.iter().map(|byte| char::from(*byte)).collect();
    assert!(text.contains("/Rect [0 100 180 160]"), "{text}");
}
