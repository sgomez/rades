//! The `/Extensions` entry of the catalog and the versions of PDF it is written for.

use crate::common;

use common::assert_golden;
use common::pades::sign;
use common::pdf::{PdfBuilder, replace};
use rades::pades::{Document, Options};

const ADBE: &str = "/ADBE << /BaseVersion /1.7 /ExtensionLevel 8 >>";

/// A one-page PDF with this header version, these catalog entries and these more objects.
fn pdf(version: &str, catalog: &str, objects: &[(u32, &str)]) -> Vec<u8> {
    let mut pdf = PdfBuilder::new(version)
        .object(1, &format!("<< /Type /Catalog /Pages 2 0 R {catalog} >>"))
        .object(2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>")
        .object(
            3,
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Resources << >> >>",
        );
    for (number, body) in objects {
        pdf = pdf.object(*number, body);
    }
    pdf.table("/Root 1 0 R").build()
}

/// What signing `pdf` appends to it.
fn appended(pdf: &[u8]) -> String {
    let signed = sign(pdf, &Options::default());
    assert!(signed.starts_with(pdf));
    String::from_utf8_lossy(&signed[pdf.len()..]).into_owned()
}

#[test]
fn a_pdf_1_7_declares_adobes_extension_level_8() {
    let text = appended(&pdf("1.7", "", &[]));

    assert!(
        text.contains(&format!("/Extensions << {ADBE} >>")),
        "{text}"
    );
}

#[test]
fn the_extensions_of_other_developers_stay() {
    let other = "/XXXX << /BaseVersion /1.7 /ExtensionLevel 1 >>";
    let text = appended(&pdf("1.7", &format!("/Extensions << {other} >>"), &[]));

    assert!(text.contains(other), "{text}");
    assert!(text.contains(ADBE), "{text}");
}

#[test]
fn an_adbe_or_an_esic_already_there_is_left_alone() {
    for present in [
        "/ADBE << /BaseVersion /1.7 /ExtensionLevel 3 >>",
        "/ESIC << /BaseVersion /1.7 /ExtensionLevel 1 >>",
    ] {
        let text = appended(&pdf("1.7", &format!("/Extensions << {present} >>"), &[]));

        assert!(text.contains(present), "{text}");
        assert!(!text.contains("/ExtensionLevel 8"), "{text}");
        assert_eq!(text.matches("/ExtensionLevel").count(), 1, "{text}");
    }
}

#[test]
fn an_extensions_dictionary_of_its_own_object_is_changed_in_place() {
    let other = "/XXXX << /BaseVersion /1.7 /ExtensionLevel 1 >>";
    let pdf = pdf(
        "1.7",
        "/Extensions 4 0 R",
        &[(4, &format!("<< {other} >>"))],
    );
    let text = appended(&pdf);

    assert!(text.contains("4 0 obj\n"), "{text}");
    assert!(text.contains(other) && text.contains(ADBE), "{text}");
    assert!(text.contains("/Extensions 4 0 R"), "{text}");
}

#[test]
fn the_catalog_is_written_once_with_the_form_and_the_extensions() {
    let text = appended(&pdf("1.7", "/AcroForm << /Fields [] >>", &[]));

    assert_eq!(text.matches("1 0 obj\n").count(), 1, "{text}");
    assert!(text.contains("/AcroForm") && text.contains(ADBE), "{text}");
}

#[test]
fn a_form_of_its_own_object_still_leaves_the_catalog_its_extensions() {
    let text = appended(&pdf("1.7", "/AcroForm 4 0 R", &[(4, "<< /Fields [] >>")]));

    assert!(text.contains("1 0 obj\n"), "{text}");
    assert!(text.contains("4 0 obj\n"), "{text}");
    assert!(text.contains(ADBE), "{text}");
}

#[test]
fn files_below_1_7_and_pdf_2_0_files_get_no_extension() {
    for (header, catalog) in [
        ("1.4", ""),
        ("1.6", ""),
        ("1.5", "/Version /1.4"),
        ("2.0", ""),
        ("1.7", "/Version /2.0"),
    ] {
        let text = appended(&pdf(header, catalog, &[]));

        assert!(!text.contains("/Extensions"), "{header} {catalog}: {text}");
    }
}

#[test]
fn the_later_of_the_header_and_the_catalog_decides() {
    for (header, catalog) in [("1.4", "/Version /1.7"), ("1.7", "/Version /1.4")] {
        let pdf = pdf(header, catalog, &[]);
        assert_eq!(Document::open(&pdf).unwrap().version().to_string(), "1.7");

        let text = appended(&pdf);

        assert!(text.contains(ADBE), "{header} {catalog}: {text}");
    }
}

#[test]
fn the_version_is_never_raised() {
    for (header, catalog) in [("1.4", ""), ("1.7", ""), ("2.0", "")] {
        let pdf = pdf(header, catalog, &[]);
        let signed = sign(&pdf, &Options::default());

        let before = Document::open(&pdf).unwrap().version();
        assert_eq!(Document::open(&signed).unwrap().version(), before);
        assert!(!String::from_utf8_lossy(&signed[pdf.len()..]).contains("/Version"));
    }
}

#[test]
fn the_extension_survives_a_second_signature_without_repeating() {
    let first = sign(&pdf("1.7", "", &[]), &Options::default());
    let second = sign(&first, &Options::default());

    let text = String::from_utf8_lossy(&second[first.len()..]);
    assert_eq!(text.matches("/ADBE").count(), 1, "{text}");
}

#[test]
fn every_case_matches_its_golden_vector() {
    let other = "/Extensions << /XXXX << /BaseVersion /1.7 /ExtensionLevel 1 >> >>";
    let esic = "/Extensions << /ESIC << /BaseVersion /1.7 /ExtensionLevel 1 >> >>";
    for (name, pdf) in [
        ("extensions-other", pdf("1.7", other, &[])),
        ("extensions-esic", pdf("1.7", esic, &[])),
        (
            "extensions-referenced",
            pdf("1.7", "/Extensions 4 0 R", &[(4, "<< >>")]),
        ),
        ("version-1-4", pdf("1.4", "", &[])),
        ("version-2-0", pdf("2.0", "", &[])),
    ] {
        assert_golden(
            &format!("pades/bb-{name}.pdf"),
            &sign(&pdf, &Options::default()),
        );
    }
}

#[test]
fn a_tampered_copy_matches_its_golden_vector() {
    let signed = sign(&pdf("1.7", "", &[]), &Options::default());
    let tampered = replace(&signed, "/ExtensionLevel 8", "/ExtensionLevel 9");

    assert_golden("pades/bb-rsa-sha256-tampered-extensions.pdf", &tampered);
}
