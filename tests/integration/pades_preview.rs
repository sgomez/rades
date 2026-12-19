//! The stamp alone as a one-page PDF, from the code that signs.

use crate::common;

use common::pades::sign;
use common::pdf::PdfBuilder;
use common::read;
use rades::Error;
use rades::pades::{Options, PdfError, Place, Rect, Stamp};

fn turned(rotate: u16) -> Vec<u8> {
    PdfBuilder::new("1.7")
        .object(1, "<< /Type /Catalog /Pages 2 0 R >>")
        .object(
            2,
            &format!(
                "<< /Type /Pages /Kids [3 0 R] /Count 1 /MediaBox [0 0 300 300] /Rotate {rotate} >>"
            ),
        )
        .object(3, "<< /Type /Page /Parent 2 0 R /Resources << >> >>")
        .table("/Root 1 0 R")
        .build()
}

fn text(pdf: &[u8]) -> String {
    pdf.iter().map(|byte| char::from(*byte)).collect()
}

/// The object after `marker`, up to its `endobj`.
fn object(pdf: &str, marker: &str) -> String {
    let (_, found) = pdf.rsplit_once(marker).expect(marker);
    found.split_once("\nendobj").unwrap().0.to_owned()
}

/// The `/BBox`, the `/Matrix` and the content of the form that an object refers to after `key`.
fn form(pdf: &str, key: &str) -> (String, String, String) {
    let (_, reference) = pdf.split_once(key).expect(key);
    let (number, _) = reference.split_once(' ').unwrap();
    let form = object(pdf, &format!("\n{number} 0 obj\n"));
    let (dict, content) = form.split_once("\nstream\n").unwrap();
    let entry = |name: &str| {
        let (_, rest) = dict.split_once(name).unwrap();
        rest.split_once(']').unwrap().0.to_owned()
    };
    (
        entry("/BBox ["),
        entry("/Matrix ["),
        content.strip_suffix("\nendstream").unwrap().to_owned(),
    )
}

fn stamps() -> Vec<Stamp> {
    let place = [Place::new(0, Rect::new(20.0, 100.0, 180.0, 160.0))];
    let jpeg = read("jpeg/rgb.jpg");
    vec![
        Stamp::new(place).text("Ana Perez\nSigned 2026"),
        Stamp::new(place).rubric(jpeg.clone()),
        Stamp::new(place).text("Ana").rubric(jpeg),
        Stamp::new(place).text("Ana Perez").font_size(9.0),
    ]
}

#[test]
fn the_preview_is_a_one_page_pdf_as_large_as_the_box() {
    let pdf = stamps()[0].preview(160.0, 60.0, 0).unwrap();
    assert!(pdf.starts_with(b"%PDF-"));
    let text = text(&pdf);
    assert_eq!(text.matches("/Type /Page ").count(), 1);
    assert!(text.contains("/MediaBox [0 0 160 60]"), "{text}");
    assert!(!text.contains("/Rotate"), "{text}");
    assert!(text.trim_end().ends_with("%%EOF"));
}

#[test]
fn the_preview_of_a_turned_page_carries_its_rotation() {
    let pdf = text(&stamps()[0].preview(160.0, 60.0, 90).unwrap());
    assert!(pdf.contains("/MediaBox [0 0 160 60]") && pdf.contains("/Rotate 90"));
}

#[test]
fn the_preview_has_the_appearance_of_the_signature() {
    for rotate in [0, 90, 180, 270] {
        for stamp in stamps() {
            let signed = text(&sign(
                &turned(rotate),
                &Options::default().stamp(stamp.clone()),
            ));
            let from_signature = form(&signed, "/AP << /N ");
            let preview = text(&stamp.preview(160.0, 60.0, rotate).unwrap());
            let from_preview = form(&preview, "/Fm ");
            assert_eq!(from_preview, from_signature, "rotate {rotate}");
        }
    }
}

#[test]
fn the_same_stamp_gives_the_same_bytes() {
    for stamp in stamps() {
        assert_eq!(
            stamp.preview(160.0, 60.0, 270).unwrap(),
            stamp.preview(160.0, 60.0, 270).unwrap()
        );
    }
}

#[test]
fn it_refuses_what_signing_refuses() {
    let stamp = &stamps()[0];
    for (width, height) in [(0.0, 60.0), (160.0, 0.0), (f64::NAN, 60.0), (-1.0, 60.0)] {
        assert!(matches!(
            stamp.preview(width, height, 0),
            Err(Error::Pdf(PdfError::EmptyStampBox(0)))
        ));
    }
    let empty = Stamp::new([]);
    assert!(matches!(
        empty.preview(160.0, 60.0, 0),
        Err(Error::Pdf(PdfError::EmptyStamp))
    ));
    let cmyk = Stamp::new([]).rubric(read("jpeg/cmyk.jpg"));
    assert!(matches!(
        cmyk.preview(160.0, 60.0, 0),
        Err(Error::Pdf(PdfError::CmykRubric))
    ));
    assert!(matches!(
        stamp.preview(160.0, 60.0, 45),
        Err(Error::Pdf(PdfError::InvalidRotation(45)))
    ));
    let big = Stamp::new([]).text("x").font_size(0.0);
    assert!(matches!(
        big.preview(160.0, 60.0, 0),
        Err(Error::Pdf(PdfError::InvalidFontSize))
    ));
}

#[test]
fn every_object_of_the_preview_is_at_the_offset_its_table_gives() {
    for stamp in stamps() {
        let pdf = stamp.preview(160.0, 60.0, 0).unwrap();
        let text = text(&pdf);
        let (_, after) = text.rsplit_once("\nxref\n").unwrap();
        let (header, entries) = after.split_once('\n').unwrap();
        let size: usize = header.strip_prefix("0 ").unwrap().parse().unwrap();
        let rows: Vec<&str> = entries.lines().take(size).collect();
        assert_eq!(rows.len(), size);
        let highest = text
            .match_indices(" 0 obj\n")
            .map(|(end, _)| {
                let start = text[..end].rfind('\n').map_or(0, |at| at + 1);
                text[start..end].parse::<usize>().unwrap()
            })
            .max()
            .unwrap();
        assert_eq!(size, highest + 1);
        for (number, row) in rows.iter().enumerate().skip(1) {
            let offset: usize = row[..10].parse().unwrap();
            let generation: usize = row[11..16].parse().unwrap();
            assert!(
                pdf[offset..].starts_with(format!("{number} {generation} obj\n").as_bytes()),
                "object {number}: {row}"
            );
        }
        let trailer = format!("/Size {size} ");
        assert!(text.contains(&trailer), "{text}");
    }
}
