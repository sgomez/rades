//! What `pades::Document` tells of the pages and of where the signature fields are.

use crate::common;

use common::pdf::PdfBuilder;
use rades::pades::{Document, PdfError};

/// A PDF with the catalog (1) and these objects; `extra` goes in the catalog.
fn pdf(extra: &str, objects: &[(u32, &str)]) -> Vec<u8> {
    let mut pdf = PdfBuilder::new("1.7").object(1, &format!("<< /Type /Catalog {extra} >>"));
    for (number, body) in objects {
        pdf = pdf.object(*number, body);
    }
    pdf.table("/Root 1 0 R").build()
}

/// Two pages, 3 and 4, under the node 2, which has `node`; `page` goes in each.
fn two_pages(node: &str, page: &str, objects: &[(u32, &str)]) -> Vec<u8> {
    let pages = [
        (
            2,
            format!("<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 {node} >>"),
        ),
        (
            3,
            format!("<< /Type /Page /Parent 2 0 R {page} /Annots [6 0 R] >>"),
        ),
        (4, format!("<< /Type /Page /Parent 2 0 R {page} >>")),
    ];
    let mut all: Vec<(u32, &str)> = pages.iter().map(|(n, b)| (*n, b.as_str())).collect();
    all.extend_from_slice(objects);
    pdf("/Pages 2 0 R /AcroForm << /Fields [5 0 R] >>", &all)
}

fn facts(bytes: &[u8]) -> Vec<(f64, f64, f64, f64, u16)> {
    let document = Document::open(bytes).unwrap();
    let pages = document.pages().unwrap();
    let seen = |p: &rades::pades::Page| {
        let r = p.visible();
        (r.left(), r.bottom(), r.right(), r.top(), p.rotate())
    };
    pages.iter().map(seen).collect()
}

const FIELD: &str = "<< /FT /Sig /T (Sig) /Subtype /Widget /Rect [10 20 110 70] /P 4 0 R >>";

#[test]
fn each_page_gives_what_is_seen_of_it_and_its_rotation() {
    let bytes = two_pages(
        "",
        "/MediaBox [0 0 200 300] /Rotate 90",
        &[(5, FIELD), (6, "<< >>")],
    );

    assert_eq!(
        facts(&bytes),
        [(0.0, 0.0, 200.0, 300.0, 90), (0.0, 0.0, 200.0, 300.0, 90)]
    );
}

#[test]
fn the_boxes_and_the_rotation_are_inherited_through_the_page_tree() {
    let bytes = two_pages(
        "/MediaBox [0 0 600 800] /CropBox [10 10 500.5 700] /Rotate -90",
        "",
        &[(5, FIELD), (6, "<< >>")],
    );

    assert_eq!(
        facts(&bytes),
        [
            (10.0, 10.0, 500.5, 700.0, 270),
            (10.0, 10.0, 500.5, 700.0, 270)
        ]
    );
}

#[test]
fn the_media_box_and_the_crop_box_are_intersected_with_corners_in_any_order() {
    let bytes = two_pages(
        "",
        "/MediaBox [200 300 0 0] /CropBox [250 20 10 400]",
        &[(5, FIELD), (6, "<< >>")],
    );

    assert_eq!(facts(&bytes)[0], (10.0, 20.0, 200.0, 300.0, 0));
}

#[test]
fn a_page_may_override_what_it_inherits() {
    let bytes = pdf(
        "/Pages 2 0 R",
        &[
            (
                2,
                "<< /Type /Pages /Kids [3 0 R] /MediaBox [0 0 10 10] /Rotate 90 >>",
            ),
            (
                3,
                "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 20 30] /Rotate 180 >>",
            ),
        ],
    );

    assert_eq!(facts(&bytes), [(0.0, 0.0, 20.0, 30.0, 180)]);
}

#[test]
fn the_page_tree_may_be_64_levels_deep() {
    let nested = |levels: u32| {
        let mut pdf = PdfBuilder::new("1.7").object(1, "<< /Type /Catalog /Pages 2 0 R >>");
        for number in 2..=levels {
            let kid = number + 1;
            pdf = pdf.object(number, &format!("<< /Type /Pages /Kids [{kid} 0 R] >>"));
        }
        pdf.object(1 + levels, "<< /Type /Page /MediaBox [0 0 9 9] >>")
            .table("/Root 1 0 R")
            .build()
    };

    assert_eq!(facts(&nested(64)), [(0.0, 0.0, 9.0, 9.0, 0)]);

    let bytes = nested(65);
    let document = Document::open(&bytes).unwrap();
    let expected = PdfError::Limit("the nesting of pages");
    assert_eq!(document.pages().unwrap_err(), &expected);
}

#[test]
fn a_null_kid_of_the_page_tree_is_no_page() {
    let bytes = pdf(
        "/Pages 2 0 R",
        &[
            (2, "<< /Type /Pages /Kids [null 3 0 R 4 0 R 9 0 R] >>"),
            (3, "<< /Type /Page /MediaBox [0 0 9 9] >>"),
            (4, "null"),
        ],
    );

    assert_eq!(facts(&bytes), [(0.0, 0.0, 9.0, 9.0, 0)]);
}

#[test]
fn a_page_whose_annots_point_to_nothing_has_no_annotations() {
    let bytes = pdf(
        "/Pages 2 0 R",
        &[(2, "<< /Type /Page /MediaBox [0 0 9 9] /Annots 9 0 R >>")],
    );

    assert_eq!(facts(&bytes), [(0.0, 0.0, 9.0, 9.0, 0)]);
}

fn position(bytes: &[u8]) -> Option<(usize, [f64; 4])> {
    let document = Document::open(bytes).unwrap();
    let field = &document.signature_fields()[0];
    field.position().unwrap().map(|p| {
        let r = p.rect();
        (p.page(), [r.left(), r.bottom(), r.right(), r.top()])
    })
}

#[test]
fn a_field_gives_its_page_and_its_box() {
    let bytes = two_pages("/MediaBox [0 0 200 200]", "", &[(5, FIELD), (6, "<< >>")]);

    assert_eq!(position(&bytes), Some((1, [10.0, 20.0, 110.0, 70.0])));
}

#[test]
fn a_field_whose_widget_is_a_kid_is_found() {
    let bytes = two_pages(
        "/MediaBox [0 0 200 200]",
        "",
        &[
            (5, "<< /FT /Sig /T (Sig) /Kids [7 0 R] >>"),
            (6, "<< >>"),
            (
                7,
                "<< /Subtype /Widget /Parent 5 0 R /Rect [70 60 10 20] /P 3 0 R >>",
            ),
        ],
    );

    assert_eq!(position(&bytes), Some((0, [10.0, 20.0, 70.0, 60.0])));
}

#[test]
fn a_widget_without_p_is_found_by_the_annots_of_the_pages() {
    let bytes = pdf(
        "/Pages 2 0 R /AcroForm << /Fields [5 0 R] >>",
        &[
            (
                2,
                "<< /Type /Pages /Kids [3 0 R 4 0 R] /MediaBox [0 0 200 200] >>",
            ),
            (3, "<< /Type /Page /Parent 2 0 R >>"),
            (4, "<< /Type /Page /Parent 2 0 R /Annots [5 0 R] >>"),
            (
                5,
                "<< /FT /Sig /T (Sig) /Subtype /Widget /Rect [1 2 3 4] >>",
            ),
        ],
    );

    assert_eq!(position(&bytes), Some((1, [1.0, 2.0, 3.0, 4.0])));
}

#[test]
fn a_field_with_no_widget_page_or_box_says_it_has_none() {
    let no_widget = "<< /FT /Sig /T (Sig) >>";
    let no_page = "<< /FT /Sig /T (Sig) /Subtype /Widget /Rect [1 2 3 4] >>";
    let no_box = "<< /FT /Sig /T (Sig) /Subtype /Widget /P 3 0 R >>";
    for field in [no_widget, no_page, no_box] {
        let bytes = two_pages("/MediaBox [0 0 9 9]", "", &[(5, field), (6, "<< >>")]);

        assert_eq!(position(&bytes), None, "{field}");
    }
}

#[test]
fn what_is_wrong_is_an_error_of_the_question_and_never_of_opening() {
    let cases: [(&str, PdfError); 10] = [
        ("/MediaBox [0 0 10]", PdfError::InvalidEntry("/MediaBox")),
        (
            "/MediaBox [0 0 10 (a)]",
            PdfError::InvalidEntry("/MediaBox"),
        ),
        (
            "/MediaBox [0 10 10 10]",
            PdfError::InvalidEntry("/MediaBox"),
        ),
        ("", PdfError::MissingEntry("/MediaBox")),
        (
            "/MediaBox [0 0 9 9] /CropBox [20 20 30 30]",
            PdfError::InvalidEntry("/CropBox"),
        ),
        (
            "/MediaBox [0 0 9 9] /CropBox [20 0 30 9]",
            PdfError::InvalidEntry("/CropBox"),
        ),
        (
            "/MediaBox [0 0 9 9] /CropBox [0 20 9 30]",
            PdfError::InvalidEntry("/CropBox"),
        ),
        (
            "/MediaBox [0 0 9 9] /Rotate 45",
            PdfError::InvalidEntry("/Rotate"),
        ),
        (
            "/MediaBox [0 0 9 9] /Rotate 90.0",
            PdfError::InvalidEntry("/Rotate"),
        ),
        ("/MediaBox [0 0 9 9]", PdfError::ReferenceLoop { object: 2 }),
    ];
    for (node, expected) in &cases {
        let bytes = if matches!(expected, PdfError::ReferenceLoop { .. }) {
            pdf(
                "/Pages 2 0 R /AcroForm << /Fields [5 0 R] >>",
                &[
                    (2, "<< /Type /Pages /Kids [3 0 R] /MediaBox [0 0 9 9] >>"),
                    (3, "<< /Type /Pages /Kids [2 0 R] >>"),
                    (5, FIELD),
                ],
            )
        } else {
            two_pages(node, "", &[(5, FIELD), (6, "<< >>")])
        };

        let document = Document::open(&bytes).unwrap();

        assert_eq!(document.pages().unwrap_err(), expected, "{node}");
        let field = &document.signature_fields()[0];
        assert_eq!(field.position().unwrap_err(), expected, "{node}");
    }
}

#[test]
fn a_damaged_box_of_a_widget_is_an_error_of_its_field_only() {
    let field = "<< /FT /Sig /T (Sig) /Subtype /Widget /Rect [1 2 3] /P 3 0 R >>";
    let bytes = two_pages("/MediaBox [0 0 9 9]", "", &[(5, field), (6, "<< >>")]);

    let document = Document::open(&bytes).unwrap();

    assert_eq!(document.pages().unwrap().len(), 2);
    let error = document.signature_fields()[0].position().unwrap_err();
    assert_eq!(error, &PdfError::InvalidEntry("/Rect"));
}

#[test]
fn a_page_that_is_not_in_the_tree_is_an_error_of_its_field() {
    let field = "<< /FT /Sig /T (Sig) /Subtype /Widget /Rect [1 2 3 4] /P 7 0 R >>";
    let bytes = two_pages(
        "/MediaBox [0 0 9 9]",
        "",
        &[(5, field), (6, "<< >>"), (7, "<< >>")],
    );

    let document = Document::open(&bytes).unwrap();

    let error = document.signature_fields()[0].position().unwrap_err();
    assert_eq!(error, &PdfError::InvalidEntry("/P"));
}
