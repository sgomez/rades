//! What `pades::Document` tells of PDFs with cross-reference tables.

use crate::common;

use common::pdf::{PdfBuilder, linearized, one_page, replace};
use rades::pades::{Document, PdfVersion, SignatureKind};

#[test]
fn an_empty_signature_field_is_listed() {
    let pdf = one_page(
        "/AcroForm 4 0 R",
        &[
            (4, "<< /Fields [5 0 R] >>"),
            (5, "<< /FT /Sig /T (First) >>"),
        ],
    );
    let bytes = pdf.build();

    let document = Document::open(&bytes).unwrap();

    let [field] = document.signature_fields() else {
        panic!("one field expected");
    };
    assert_eq!(field.name(), "First");
    assert!(field.signature().is_none());
}

fn signed(sub_filter: &str, rest: &str) -> Vec<u8> {
    one_page(
        "/AcroForm 4 0 R",
        &[
            (4, "<< /Fields [5 0 R] >>"),
            (5, "<< /FT /Sig /T (First) /V 6 0 R >>"),
            (
                6,
                &format!("<< /Type /Sig {sub_filter} /ByteRange [0 20 30 10] {rest} >>"),
            ),
        ],
    )
    .build()
}

#[test]
fn a_signature_comes_with_its_dictionary() {
    let bytes = signed(
        "/SubFilter /ETSI.CAdES.detached",
        "/Contents <3003020101 00 0>",
    );

    let document = Document::open(&bytes).unwrap();

    let signature = document.signature_fields()[0].signature().unwrap();
    assert_eq!(signature.sub_filter(), Some("ETSI.CAdES.detached"));
    assert_eq!(signature.byte_range(), Ok(&[0..20, 30..40][..]));
    assert_eq!(signature.contents(), [0x30, 3, 2, 1, 1, 0, 0]);
}

#[test]
fn the_sub_filter_decides_the_kind() {
    for (sub_filter, kind) in [
        ("/SubFilter /ETSI.CAdES.detached", SignatureKind::Signature),
        ("/SubFilter /adbe.pkcs7.detached", SignatureKind::Signature),
        ("/SubFilter /adbe.pkcs7.sha1", SignatureKind::Signature),
        ("/SubFilter /ETSI.RFC3161", SignatureKind::DocumentTimeStamp),
        ("/SubFilter /PBAD.PAdES", SignatureKind::Unknown),
        ("", SignatureKind::Unknown),
    ] {
        let bytes = signed(sub_filter, "");
        let document = Document::open(&bytes).unwrap();
        let signature = document.signature_fields()[0].signature().unwrap();
        assert_eq!(signature.kind(), kind, "{sub_filter}");
    }
}

#[test]
fn bytes_after_the_last_range_are_told() {
    let reaching = |before_end: usize| {
        let bytes = signed("", "/Pad (0000)");
        let length = format!("[0 20 30 {:04}]", bytes.len() - 30 - before_end);
        let bytes = replace(&bytes, "[0 20 30 10]", "[0 20 30 0000]");
        replace(
            &replace(&bytes, "(0000)", "(00)"),
            "[0 20 30 0000]",
            &length,
        )
    };
    for (before_end, follow) in [(0, false), (1, true)] {
        let bytes = reaching(before_end);
        let document = Document::open(&bytes).unwrap();
        let signature = document.signature_fields()[0].signature().unwrap();
        assert_eq!(signature.bytes_follow(), follow);
    }
}

/// The name of each signature field and whether it is signed.
fn fields(bytes: &[u8]) -> Vec<(String, bool)> {
    let document = Document::open(bytes).unwrap();
    let fields = document.signature_fields().iter();
    let facts = fields.map(|field| (field.name().to_owned(), field.signature().is_some()));
    facts.collect()
}

fn named(names: &[(&str, bool)]) -> Vec<(String, bool)> {
    let names = names.iter();
    names
        .map(|(name, signed)| ((*name).to_owned(), *signed))
        .collect()
}

const SIGNATURE: &str =
    "<< /Type /Sig /SubFilter /ETSI.CAdES.detached /ByteRange [0 20 30 10] /Contents <00> >>";

#[test]
fn a_nested_field_has_its_full_name() {
    let pdf = one_page(
        "/AcroForm << /Fields [4 0 R 7 0 R 9 0 R] >>",
        &[
            (4, "<< /T (Parties) /Kids [5 0 R 6 0 R] >>"),
            (5, "<< /T (Buyer) /FT /Sig /Parent 4 0 R >>"),
            (6, "<< /T (Notes) /FT /Tx /Parent 4 0 R >>"),
            (7, "<< /T (Witness) /FT /Sig /Kids [8 0 R] >>"),
            (8, "<< /Type /Annot /Subtype /Widget /Parent 7 0 R >>"),
            (9, "<< /FT /Sig /Kids [10 0 R] >>"),
            (10, "<< /T (Nameless parent) /Parent 9 0 R >>"),
        ],
    );
    let expected = named(&[
        ("Parties.Buyer", false),
        ("Witness", false),
        ("Nameless parent", false),
    ]);
    assert_eq!(fields(&pdf.build()), expected);
}

#[test]
fn the_type_and_the_value_are_inherited() {
    for (parent, child) in [
        ("/FT /Sig /V 6 0 R", ""),
        ("/FT /Sig", "/V 6 0 R"),
        ("/V 6 0 R", "/FT /Sig"),
        ("/FT /Tx /V 6 0 R", "/FT /Sig /V null"),
        ("/FT /Sig /V 6 0 R", "/V 99 0 R"),
    ] {
        let pdf = one_page(
            "/AcroForm << /Fields [4 0 R] >>",
            &[
                (4, &format!("<< /T (A) {parent} /Kids [5 0 R] >>")),
                (5, &format!("<< /T (B) {child} /Parent 4 0 R >>")),
                (6, SIGNATURE),
            ],
        );
        assert_eq!(
            fields(&pdf.build()),
            named(&[("A.B", true)]),
            "{parent} {child}"
        );
    }
}

#[test]
fn the_form_and_its_fields_may_be_missing_direct_or_referenced() {
    let one = named(&[("First", false)]);
    for (catalog, expected) in [
        ("", vec![]),
        ("/AcroForm null", vec![]),
        ("/AcroForm 99 0 R", vec![]),
        ("/AcroForm << >>", vec![]),
        ("/AcroForm << /Fields [null 99 0 R] >>", vec![]),
        ("/AcroForm 4 0 R", vec![]),
        ("/AcroForm << /Fields [6 0 R] >>", one.clone()),
        ("/AcroForm << /Fields 7 0 R >>", one.clone()),
        ("/AcroForm 5 0 R", one),
    ] {
        let pdf = one_page(
            catalog,
            &[
                (4, "<< /SigFlags 3 >>"),
                (5, "<< /Fields 7 0 R >>"),
                (6, "<< /FT /Sig /T 8 0 R >>"),
                (7, "[6 0 R]"),
                (8, "(First)"),
            ],
        );
        assert_eq!(fields(&pdf.build()), expected, "{catalog}");
    }
}

#[test]
fn the_newest_version_of_each_object_wins() {
    let pdf = one_page(
        "/AcroForm 4 0 R",
        &[(4, "<< /Fields [5 0 R] >>"), (5, "<< /FT /Sig /T (Old) >>")],
    );
    let second = pdf
        .object(6, SIGNATURE)
        .object(5, "<< /FT /Sig /T (New) /V 6 0 R >>")
        .table("/Root 1 0 R");
    let third = second
        .clone()
        .object(4, "<< /Fields [5 0 R 7 0 R] >>")
        .object(7, "<< /FT /Sig /T (Next) >>")
        .table("/Root 1 0 R");

    assert_eq!(fields(&second.build()), named(&[("New", true)]));
    let expected = named(&[("New", true), ("Next", false)]);
    assert_eq!(fields(&third.build()), expected);
}

#[test]
fn an_object_freed_by_a_later_revision_is_gone() {
    let pdf = one_page(
        "/AcroForm << /Fields [4 0 R] >>",
        &[(4, "<< /FT /Sig /T (Gone) >>")],
    );
    let previous = pdf.section();
    let bytes = pdf.raw("xref\n4 1\n0000000000 00001 f \n");
    let at = bytes.len() - "xref\n4 1\n0000000000 00001 f \n".len();
    let bytes = bytes.raw(&format!(
        "trailer\n<< /Size 5 /Root 1 0 R /Prev {previous} >>\nstartxref\n{at}\n%%EOF\n"
    ));
    assert_eq!(fields(&bytes.build()), []);
}

#[test]
fn a_linearized_file_opens_untouched_and_updated() {
    let pdf = linearized(&[
        (
            1,
            "<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [4 0 R] >> >>",
        ),
        (2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>"),
        (
            3,
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Resources << >> >>",
        ),
        (4, "<< /FT /Sig /T (First) >>"),
    ]);
    assert_eq!(fields(&pdf.clone().build()), named(&[("First", false)]));

    let updated = pdf
        .object(5, SIGNATURE)
        .object(4, "<< /FT /Sig /T (First) /V 5 0 R >>")
        .table("/Root 1 0 R");
    assert_eq!(fields(&updated.build()), named(&[("First", true)]));
}

#[test]
fn the_version_is_the_higher_of_the_header_and_the_catalog() {
    for (header, catalog, (major, minor)) in [
        ("1.4", "", (1, 4)),
        ("1.4", "/Version /1.7", (1, 7)),
        ("1.7", "/Version /1.4", (1, 7)),
        ("1.7", "/Version /2.0", (2, 0)),
        ("2.0", "", (2, 0)),
    ] {
        let bytes = PdfBuilder::new(header)
            .object(1, &format!("<< /Type /Catalog {catalog} >>"))
            .table("/Root 1 0 R")
            .build();
        let version = Document::open(&bytes).unwrap().version();
        assert_eq!(version, PdfVersion { major, minor });
        assert_eq!(version.to_string(), format!("{major}.{minor}"));
    }
}

#[test]
fn names_and_strings_are_read_however_they_are_written() {
    for (written, name) in [
        ("(a\\(b\\)\\\\(c))", "a(b)\\(c)"),
        ("(a\\\nb\\\r\nc\\\rd)", "abcd"),
        ("(a\r\nb\rc\nd)", "a\nb\nc\nd"),
        ("(\\n\\r\\t\\b\\f)", "\n\r\t\u{8}\u{c}"),
        ("(\\1012\\53\\0538\\7z)", "A2++8\u{7}z"),
        ("(\\q)", "q"),
        ("<41 4\n2 5>", "ABP"),
        ("<FEFF00D1D83DDE00>", "\u{d1}\u{1f600}"),
        ("<EFBBBFC3B1>", "\u{f1}"),
        ("<A0189ED1>", "\u{20ac}\u{2d8}\u{17e}\u{d1}"),
        ("% why not\n (x)", "x"),
    ] {
        let pdf = one_page(
            "/AcroForm << /Fields [4 0 R] >>",
            &[(4, &format!("<< /#46T /S#69g /T {written} >>"))],
        );
        assert_eq!(fields(&pdf.build()), named(&[(name, false)]), "{written}");
    }
}
