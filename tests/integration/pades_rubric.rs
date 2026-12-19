//! Visible signatures with a rubric: the JPEG in the appearance of a stamp.

use crate::common;

use common::pades::{RSA_SHA256, pending, sign};
use common::pdf::{PdfBuilder, replace};
use common::{assert_golden, read};
use rades::Error;
use rades::pades::{Options, PdfError, Place, Rect, Stamp};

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

fn jpeg(name: &str) -> Vec<u8> {
    read(&format!("jpeg/{name}.jpg"))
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
    let (_, reference) = widget.split_once("/AP << /N ").expect("an appearance");
    let (number, _) = reference.split_once(' ').unwrap();
    let form = object(pdf, &format!("\n{number} 0 obj\n"));
    let (dict, content) = form.split_once("\nstream\n").unwrap();
    (
        dict.to_owned(),
        content.strip_suffix("\nendstream").unwrap().to_owned(),
    )
}

fn refused(options: &Options) -> Error {
    let pdf = turned(0);
    pending(&pdf, "signer-rsa", RSA_SHA256, options)
        .err()
        .unwrap()
}

#[test]
fn the_jpeg_is_embedded_as_it_comes_and_drawn_as_large_as_the_box_allows_and_centred() {
    // The picture is 40 by 20: in a box of 160 by 60 the height limits it, to 120 by 60.
    let file = jpeg("gray");
    let signed = sign(
        &turned(0),
        &visible(at(0, [20.0, 100.0, 180.0, 160.0]).rubric(file.clone())),
    );
    let (dict, content) = appearance(&signed);
    assert_eq!(content, "q 120 0 0 60 20 0 cm\n/Im Do\nQ");
    let (_, image) = dict.split_once("/XObject << /Im ").unwrap();
    let (number, _) = image.split_once(' ').unwrap();
    let image = object(&signed, &format!("\n{number} 0 obj\n"));
    let (header, stream) = image.split_once("\nstream\n").unwrap();
    assert!(
        header.starts_with(
            "<< /Type /XObject /Subtype /Image /Width 40 /Height 20 /ColorSpace /DeviceGray \
             /BitsPerComponent 8 /Filter /DCTDecode /Length 228 >>"
        ),
        "{header}"
    );
    let embedded: Vec<u8> = stream
        .strip_suffix("\nendstream")
        .unwrap()
        .chars()
        .map(|c| u8::try_from(u32::from(c)).unwrap())
        .collect();
    assert_eq!(embedded, file);

    // In a box of 60 by 160 the width limits it, to 60 by 30, in the middle.
    let tall = sign(
        &turned(0),
        &visible(at(0, [20.0, 100.0, 80.0, 260.0]).rubric(file)),
    );
    assert_eq!(appearance(&tall).1, "q 60 0 0 30 0 65 cm\n/Im Do\nQ");
}

#[test]
fn the_rubric_is_behind_the_text() {
    let stamp = at(0, [20.0, 100.0, 180.0, 160.0])
        .text("Ana")
        .rubric(jpeg("rgb"));
    let (dict, content) = appearance(&sign(&turned(0), &visible(stamp)));
    assert!(
        content.starts_with("q 120 0 0 60 20 0 cm\n/Im Do\nQ\nBT\n0 g\n/F 12 Tf\n"),
        "{content}"
    );
    assert!(dict.contains("/Font << /F ") && dict.contains("/XObject << /Im "));
}

#[test]
fn the_rubric_is_drawn_upright_on_a_turned_page() {
    for (rotate, matrix, drawing) in [
        (0, "1 0 0 1 0 0", "q 120 0 0 60 20 0 cm"),
        (90, "0 1 -1 0 160 0", "q 60 0 0 30 0 65 cm"),
        (180, "-1 0 0 -1 160 60", "q 120 0 0 60 20 0 cm"),
        (270, "0 -1 1 0 0 60", "q 60 0 0 30 0 65 cm"),
    ] {
        let stamp = at(1, [20.0, 100.0, 180.0, 160.0]).rubric(jpeg("gray"));
        let (dict, content) = appearance(&sign(&turned(rotate), &visible(stamp)));
        assert!(dict.contains(&format!("/Matrix [{matrix}]")), "{dict}");
        assert!(content.starts_with(drawing), "{rotate}: {content}");
    }
}

#[test]
fn the_jpeg_is_in_the_pdf_once_whatever_its_use() {
    let signed = sign(
        &turned(0),
        &visible(at(0, [0.0, 0.0, 50.0, 50.0]).rubric(jpeg("gray"))),
    );
    let text: String = signed.iter().map(|byte| char::from(*byte)).collect();
    assert_eq!(text.matches("/Subtype /Image").count(), 1);
}

#[test]
fn gray_and_three_component_jpegs_are_accepted_baseline_or_progressive() {
    for (name, space, size) in [
        ("gray", "DeviceGray", "/Width 40 /Height 20"),
        ("rgb", "DeviceRGB", "/Width 40 /Height 20"),
        ("progressive", "DeviceRGB", "/Width 20 /Height 40"),
    ] {
        let stamp = at(0, [0.0, 0.0, 50.0, 50.0]).rubric(jpeg(name));
        let signed = sign(&turned(0), &visible(stamp));
        let image = object(&signed, "/Subtype /Image");
        assert!(image.contains(size), "{name}: {image}");
        assert!(image.contains(&format!("/ColorSpace /{space} ")), "{name}");
    }
}

#[test]
fn a_rubric_that_cannot_be_embedded_is_refused_before_any_data_to_sign() {
    let area = [10.0, 10.0, 110.0, 60.0];
    let mut truncated = jpeg("rgb");
    truncated.truncate(100);
    let mut no_end = jpeg("rgb");
    no_end.truncate(no_end.len() - 2);
    let mut no_picture = jpeg("rgb")[..2].to_vec();
    no_picture.extend([0xff, 0xd9]);
    for (file, error, message) in [
        (
            jpeg("cmyk"),
            PdfError::CmykRubric,
            "rubric is a cmyk jpeg, which is not supported",
        ),
        (
            jpeg("arith"),
            PdfError::UnsupportedRubric("uses arithmetic coding"),
            "rubric is a jpeg that a pdf cannot hold: it uses arithmetic coding",
        ),
        (
            b"GIF89a not a jpeg".to_vec(),
            PdfError::DamagedRubric("it does not start with a jpeg marker"),
            "rubric is not a valid jpeg: it does not start with a jpeg marker",
        ),
        (
            Vec::new(),
            PdfError::DamagedRubric("it does not start with a jpeg marker"),
            "rubric is not a valid jpeg: it does not start with a jpeg marker",
        ),
        (
            truncated,
            PdfError::DamagedRubric("a segment is cut short"),
            "rubric is not a valid jpeg: a segment is cut short",
        ),
        (
            no_end,
            PdfError::DamagedRubric("it has no end of image"),
            "rubric is not a valid jpeg: it has no end of image",
        ),
        (
            no_picture,
            PdfError::DamagedRubric("it has no frame header"),
            "rubric is not a valid jpeg: it has no frame header",
        ),
    ] {
        assert_eq!(error.to_string(), message);
        let stamp = at(0, area).rubric(file);
        assert_eq!(refused(&visible(stamp)), error.into(), "{message}");
    }
}

#[test]
fn a_frame_that_is_not_8_bits_or_not_gray_or_three_components_is_refused() {
    let frame = |precision: u8, height: u16, width: u16, components: u8| {
        let mut file = vec![0xff, 0xd8, 0xff, 0xc0, 0, 8 + 3 * components];
        file.extend([precision]);
        file.extend(height.to_be_bytes());
        file.extend(width.to_be_bytes());
        file.push(components);
        file.extend((0..components).flat_map(|n| [n + 1, 0x11, 0]));
        file.extend([0xff, 0xda, 0, 2, 0xff, 0xd9]);
        file
    };
    for (file, error) in [
        (
            frame(12, 4, 4, 1),
            PdfError::UnsupportedRubric("is not 8 bits"),
        ),
        (
            frame(8, 4, 4, 2),
            PdfError::UnsupportedRubric("has two components"),
        ),
        (
            frame(8, 0, 4, 1),
            PdfError::DamagedRubric("a side has no pixels"),
        ),
        (
            frame(8, 4, 0, 3),
            PdfError::DamagedRubric("a side has no pixels"),
        ),
    ] {
        let stamp = at(0, [10.0, 10.0, 110.0, 60.0]).rubric(file);
        assert_eq!(refused(&visible(stamp)), error.into());
    }
    assert!(
        pending(
            &turned(0),
            "signer-rsa",
            RSA_SHA256,
            &visible(at(0, [10.0, 10.0, 110.0, 60.0]).rubric(frame(8, 4, 4, 3)))
        )
        .is_ok()
    );
}

#[test]
fn every_rubric_matches_its_golden_vector() {
    let text = "Firmado por: Iñigo Núñez Ávila\nFecha: 21/10/2026";
    let place = [20.0, 30.0, 180.0, 110.0];
    for rotate in [0, 90, 180, 270] {
        let alone = at(1, place).rubric(jpeg("gray"));
        let both = at(1, place).text(text).rubric(jpeg("rgb"));
        let signed = sign(&turned(rotate), &visible(alone));
        assert_golden(&format!("pades/bb-rubric-{rotate}.pdf"), &signed);
        let signed = sign(&turned(rotate), &visible(both));
        assert_golden(&format!("pades/bb-rubric-text-{rotate}.pdf"), &signed);
    }
    let progressive = at(0, place).rubric(jpeg("progressive"));
    assert_golden(
        "pades/bb-rubric-progressive.pdf",
        &sign(&turned(0), &visible(progressive)),
    );
}

#[test]
fn a_copy_with_its_rubric_tampered_matches_its_golden_vector() {
    let stamp = at(0, [20.0, 30.0, 180.0, 110.0]).rubric(jpeg("gray"));
    let signed = sign(&turned(0), &visible(stamp));
    let tampered = replace(&signed, "/Width 40 /Height 20", "/Width 41 /Height 20");
    assert_golden("pades/bb-rubric-tampered-image.pdf", &tampered);
}

#[test]
fn a_rubric_in_an_existing_field_takes_the_box_of_the_field() {
    let field = "<< /Type /Annot /Subtype /Widget /FT /Sig /T (Approval) /F 4 \
                 /Rect [10 20 110 70] /P 3 0 R >>";
    let pdf = PdfBuilder::new("1.7")
        .object(
            1,
            "<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [4 0 R] >> >>",
        )
        .object(2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>")
        .object(
            3,
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Resources << >> /Annots [4 0 R] >>",
        )
        .object(4, field)
        .table("/Root 1 0 R")
        .build();
    let stamp = Stamp::new([]).rubric(jpeg("gray"));
    let signed = sign(&pdf, &Options::default().stamp(stamp).field("Approval"));
    // 100 by 50: the picture of 40 by 20 is drawn at 100 by 50.
    assert_eq!(appearance(&signed).1, "q 100 0 0 50 0 0 cm\n/Im Do\nQ");
}

#[test]
fn the_debug_output_of_a_stamp_gives_the_size_of_its_rubric_and_not_its_bytes() {
    let bytes = jpeg("rgb");
    let shown = format!("{:?}", at(0, [0.0, 0.0, 50.0, 50.0]).rubric(bytes.clone()));
    assert!(
        shown.contains(&format!("Rubric({} bytes)", bytes.len())),
        "{shown}"
    );
    assert!(!shown.contains(&format!("{:?}", &bytes[..16])), "{shown}");
}
