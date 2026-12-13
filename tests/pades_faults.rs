//! Which departures from the standard `pades::Document` accepts, and the error of each other one.

mod common;

use common::pdf::{PdfBuilder, one_page, replace};
use rades::Error;
use rades::pades::{Document, PdfError};

fn error(bytes: &[u8]) -> PdfError {
    match Document::open(bytes) {
        Err(Error::Pdf(error)) => error,
        Err(error) => panic!("not a pdf error: {error}"),
        Ok(_) => panic!("the pdf opened"),
    }
}

fn field_names(bytes: &[u8]) -> Vec<String> {
    let document = Document::open(bytes).unwrap();
    let fields = document.signature_fields().iter();
    fields.map(|field| field.name().to_owned()).collect()
}

/// A PDF whose form is object 4 and whose only field is object 5.
fn one_field(field: &str) -> PdfBuilder {
    one_page(
        "/AcroForm 4 0 R",
        &[(4, "<< /Fields [5 0 R] >>"), (5, field)],
    )
}

fn simple() -> PdfBuilder {
    one_field("<< /FT /Sig /T (First) >>")
}

fn position(bytes: &[u8], text: &str) -> usize {
    let at = bytes
        .windows(text.len())
        .rposition(|w| w == text.as_bytes());
    at.unwrap()
}

/// The same file with `startxref` pointing elsewhere.
fn pointing(pdf: &PdfBuilder, offset: usize) -> Vec<u8> {
    let from = format!("startxref\n{}\n", pdf.section());
    let to = format!("startxref\n{offset}\n");
    replace(&pdf.clone().build(), &from, &to)
}

#[test]
fn harmless_departures_open() {
    let simple = simple();
    let bytes = simple.clone().build();
    let older = format!("/Prev {}", simple.section());
    let updated = simple
        .clone()
        .object(6, "null")
        .table("/Root 1 0 R")
        .build();
    let field = position(&bytes, "5 0 obj");
    for (departure, bytes) in [
        (
            "a blank before an object",
            replace(
                &bytes,
                &format!("{field:010}"),
                &format!("{:010}", field - 1),
            ),
        ),
        (
            "an object that /Size leaves out",
            replace(&bytes, "/Size 6", "/Size 5"),
        ),
        (
            "a repeated key that nothing reads",
            one_field("<< /FT /Sig /T (First) /X 1 /X 2 >>").build(),
        ),
        (
            "a repeated key with one value that is not null",
            one_field("<< /FT /Sig /T null /T (First) >>").build(),
        ),
        (
            "a blank before xref",
            pointing(&simple, simple.section() - 1),
        ),
        (
            "a blank before an older xref",
            replace(&updated, &older, &format!("/Prev {}", simple.section() - 1)),
        ),
        (
            "entries of 19 bytes",
            replace(&bytes, "65535 f \n", "65535 f\n"),
        ),
        (
            "entries of 21 bytes",
            replace(&bytes, "65535 f \n", "65535 f  \n"),
        ),
        ("nothing after %%EOF", bytes[..bytes.len() - 1].to_vec()),
        (
            "blanks after %%EOF",
            [&bytes[..], b" \r\n\0\t\x0c"].concat(),
        ),
        (
            "null entries",
            replace(
                &bytes,
                "/Root 1 0 R",
                "/Root 1 0 R /Encrypt null /Prev null /XRefStm null",
            ),
        ),
    ] {
        assert_eq!(field_names(&bytes), ["First"], "{departure}");
    }
}

#[test]
fn each_fault_of_the_structure_has_its_error() {
    let simple = simple();
    let bytes = simple.clone().build();
    let section = simple.section();
    let after = bytes.len() + 9;
    let entry = position(&bytes, "0000000000 65535 f");
    let syntax = |offset, expected| PdfError::Syntax { offset, expected };
    let no_section = |offset| PdfError::NoXrefSection { offset };
    let with_root = |root: &str| replace(&bytes, "/Root 1 0 R", root);
    for (bytes, expected) in [
        (vec![], PdfError::NoHeader),
        (replace(&bytes, "%PDF-1.7", "%PDF-x.7"), PdfError::NoHeader),
        ([b"\n", &bytes[..]].concat(), PdfError::NoHeader),
        (bytes[..bytes.len() - 10].to_vec(), PdfError::NoEndOfFile),
        ([&bytes[..], b"more"].concat(), PdfError::NoEndOfFile),
        (
            replace(&bytes, "startxref", "startxxxx"),
            PdfError::NoStartXref,
        ),
        (
            replace(&bytes, &format!("{section}\n%%EOF"), "%%EOF"),
            PdfError::NoStartXref,
        ),
        (pointing(&simple, 0), no_section(0)),
        (
            pointing(&simple, section + 1),
            no_section(section as u64 + 1),
        ),
        (pointing(&simple, after), no_section(after as u64)),
        (with_root("/Root 1 0 R /Prev 0"), no_section(0)),
        (
            with_root("/Root 1 0 R /Prev -1"),
            PdfError::InvalidEntry("/Prev"),
        ),
        (
            replace(&bytes, "65535 f", "65535 x"),
            syntax(entry + 17, "n"),
        ),
        (
            replace(&bytes, "0 6\n", "0 7\n"),
            syntax(position(&bytes, "trailer"), "a number"),
        ),
        (
            replace(&bytes, "0 6\n", "0 1\n"),
            syntax(entry + 37, "a number"),
        ),
        (
            replace(&bytes, "trailer\n", "0 1\n0000000000 65535 f \ntrailer\n"),
            PdfError::InvalidEntry("cross-reference table"),
        ),
        (
            replace(&bytes, "trailer\n", "trailer\n0 "),
            PdfError::InvalidEntry("trailer"),
        ),
        (with_root(""), PdfError::MissingEntry("/Root")),
        (with_root("/Root 4"), PdfError::InvalidEntry("/Root")),
        (with_root("/Root 2 0 R"), PdfError::InvalidEntry("/Root")),
        (with_root("/Root 9 0 R"), PdfError::InvalidEntry("/Root")),
        (
            replace(&bytes, "/Size 6", ""),
            PdfError::MissingEntry("/Size"),
        ),
        (
            replace(&bytes, "/Size 6", "/Size /6"),
            PdfError::InvalidEntry("/Size"),
        ),
    ] {
        assert_eq!(
            error(&bytes),
            expected,
            "{}",
            String::from_utf8_lossy(&bytes)
        );
    }
}

#[test]
fn each_invalid_entry_of_the_form_has_its_error() {
    const SIGNED: &str = "/FT /Sig /T (First) /V";
    for (entry, field) in [
        ("/FT", "/FT (Sig)"),
        ("/T", "/FT /Sig /T /First"),
        ("/Kids", "/FT /Sig /Kids 1"),
        ("/Kids", "/FT /Sig /Kids [1]"),
        ("/Kids", "/FT /Sig /Kids [<< /T (Direct) >>]"),
        ("/Kids", "/FT /Sig /Kids [6 0 R]"),
        ("/V", "/FT /Sig /V (signature)"),
        (
            "/SubFilter",
            &format!("{SIGNED} << /SubFilter (ETSI.RFC3161) >>"),
        ),
        ("/Contents", &format!("{SIGNED} << /Contents /00 >>")),
    ] {
        let bytes = one_page(
            "/AcroForm 4 0 R",
            &[
                (4, "<< /Fields [5 0 R] >>"),
                (5, &format!("<< {field} >>")),
                (6, "(not a field)"),
            ],
        );
        assert_eq!(
            error(&bytes.build()),
            PdfError::InvalidEntry(entry),
            "{field}"
        );
    }
    for (entry, catalog) in [
        ("/AcroForm", "/AcroForm []"),
        ("/Fields", "/AcroForm << /Fields 5 >>"),
        (
            "/Fields",
            "/AcroForm << /Fields [<< /T (Direct) /FT /Sig >>] >>",
        ),
        ("/Version", "/Version 1.7"),
        ("/Version", "/Version /Last"),
        ("/Version", "/Version /1.75"),
    ] {
        let bytes = one_page(catalog, &[]).build();
        assert_eq!(error(&bytes), PdfError::InvalidEntry(entry), "{catalog}");
    }
}

#[test]
fn a_byte_range_that_is_not_one_is_an_error_of_its_signature() {
    for (range, expected) in [
        ("[0 10 20 99999]", PdfError::ByteRangePastEnd),
        ("[0 99999 10 10]", PdfError::ByteRangePastEnd),
        ("[99999 0]", PdfError::ByteRangePastEnd),
        ("[10 9223372036854775807]", PdfError::ByteRangePastEnd),
        ("0", PdfError::InvalidEntry("/ByteRange")),
        ("[0 10 20]", PdfError::InvalidEntry("/ByteRange")),
        ("[0 -10]", PdfError::InvalidEntry("/ByteRange")),
        ("[0 1.5]", PdfError::InvalidEntry("/ByteRange")),
    ] {
        let value = format!("<< /ByteRange {range} /Contents <3000> >>");
        let bytes = one_field(&format!("<< /FT /Sig /T (First) /V {value} >>")).build();
        let document = Document::open(&bytes).unwrap();
        let signature = document.signature_fields()[0].signature().unwrap();
        assert_eq!(signature.byte_range(), Err(&expected), "{range}");
        assert!(signature.bytes_follow());
        assert_eq!(signature.contents(), [0x30, 0]);
    }
}

#[test]
fn a_repeated_key_is_an_error_when_it_is_read() {
    let bytes = one_field("<< /FT /Sig /T (First) /T (Second) >>").build();
    let expected = PdfError::RepeatedKey("/T".to_owned());
    assert_eq!(error(&bytes), expected);
}

#[test]
fn an_object_must_be_where_the_table_says() {
    let simple = simple();
    let bytes = simple.clone().build();
    let offset = position(&bytes, "5 0 obj");
    for (from, to) in [
        ("5 0 obj", "7 0 obj"),
        ("5 0 obj", "5 1 obj"),
        ("5 0 obj", "5 0 xxx"),
        (&format!("{offset:010}"), "0000000000"),
        (&format!("{offset:010}"), "9999999999"),
        (&format!("{offset:010}"), &format!("{:010}", offset + 1)),
        (
            &format!("{offset:010} 00000"),
            &format!("{offset:010} 00001"),
        ),
    ] {
        let expected = PdfError::MisplacedObject { object: 5 };
        assert_eq!(error(&replace(&bytes, from, to)), expected, "{to}");
    }
}

#[test]
fn a_reference_to_another_generation_names_nothing() {
    let pdf = one_page(
        "/AcroForm << /Fields [4 1 R] >>",
        &[(4, "<< /FT /Sig /T (First) >>")],
    );
    assert_eq!(field_names(&pdf.build()), [""; 0]);
}

#[test]
fn each_fault_of_syntax_says_where_and_what_was_expected() {
    const BEFORE: &str = "<< /FT /Sig /X ";
    for (value, at, expected) in [
        ("<41 4x>", 5, "a hexadecimal digit"),
        ("[1 2 }", 5, "an object"),
        ("<< 1 2 >>", 3, "a dictionary key"),
        ("nothing", 0, "an object"),
        ("nullify", 0, "an object"),
        ("1.2.3", 0, "a number"),
        ("--5", 0, "a number"),
        ("-", 0, "a number"),
        (".", 0, "a number"),
        ("/A#4", 2, "two hexadecimal digits after #"),
        ("/A#xx", 2, "two hexadecimal digits after #"),
        ("1 >> 5", 5, "endobj"),
    ] {
        let bytes = one_field(&format!("{BEFORE}{value}")).build();
        let offset = position(&bytes, BEFORE) + BEFORE.len() + at;
        let expected = PdfError::Syntax { offset, expected };
        assert_eq!(error(&bytes), expected, "{value}");
    }
}

#[test]
fn a_string_that_never_ends_is_an_error() {
    let bytes = one_field("<< /FT /Sig /X (open (nested)").build();
    let expected = PdfError::Syntax {
        offset: bytes.len(),
        expected: ")",
    };
    assert_eq!(error(&bytes), expected);
}

#[test]
fn an_encrypted_pdf_is_told_before_reading_any_object() {
    let encrypted = |pdf: PdfBuilder| pdf.table("/Root 9 0 R /Encrypt 8 0 R");
    let plain = PdfBuilder::new("1.7").object(1, "<< /Type /Catalog >>");
    for pdf in [
        encrypted(plain.clone()),
        encrypted(plain.clone()).object(2, "1").table("/Root 1 0 R"),
        plain.clone().table("/Root 1 0 R /Encrypt << >> /XRefStm 9"),
    ] {
        assert_eq!(error(&pdf.build()), PdfError::UnsupportedEncryption);
    }
    let stream =
        "<< /Type /XRef /Size 3 /W [1 2 1] /Encrypt 8 0 R /Length 0 >> stream\n\nendstream";
    assert_eq!(error(&xref_stream(stream)), PdfError::UnsupportedEncryption);
}

/// A PDF whose only cross-reference section is object 2.
fn xref_stream(object: &str) -> Vec<u8> {
    let pdf = PdfBuilder::new("1.7").object(1, "<< /Type /Catalog >>");
    let at = pdf.len();
    let pdf = pdf.object(2, object);
    pdf.raw(&format!("startxref\n{at}\n%%EOF\n")).build()
}

#[test]
fn an_object_that_is_not_a_cross_reference_stream_is_no_section() {
    for object in ["<< /Type /Catalog >>", "<< /Type /ObjStm /Length 0 >>", "1"] {
        let error = error(&xref_stream(object));
        assert!(matches!(error, PdfError::NoXrefSection { .. }), "{object}");
    }
}

#[test]
fn every_kind_of_value_is_read() {
    let values =
        "true false null 0 -1 +1 1.5 -.5 4. 99999999999999999999 1 0 R (a) <61> /A [] << >>";
    let bytes = one_field(&format!(
        "<< /X [{values}] % comment )\n /FT /Sig /T (First) >>"
    ));
    assert_eq!(field_names(&bytes.build()), ["First"]);
}

#[test]
fn each_error_tells_its_detail() {
    for (error, text) in [
        (PdfError::NoHeader, "file does not start with a pdf header"),
        (PdfError::NoEndOfFile, "file does not end in %%EOF"),
        (
            PdfError::NoXrefSection { offset: 9 },
            "no cross-reference section at offset 9",
        ),
        (
            PdfError::Syntax {
                offset: 7,
                expected: "endobj",
            },
            "expected endobj at offset 7",
        ),
        (
            PdfError::ReferenceLoop { object: 4 },
            "following references reaches object 4 twice",
        ),
        (
            PdfError::Limit("the nesting of objects"),
            "pdf exceeds the limit on the nesting of objects",
        ),
        (PdfError::InvalidEntry("/Kids"), "pdf has an invalid /Kids"),
        (
            PdfError::UnsupportedFilter("LZWDecode".into()),
            "filter LZWDecode is not supported in this kind of stream",
        ),
        (
            PdfError::DamagedStream("its png rows"),
            "a stream is damaged: its png rows",
        ),
        (
            PdfError::StreamSyntax {
                stream: 8,
                offset: 7,
                expected: "an object",
            },
            "expected an object at offset 7 of object stream 8",
        ),
        (
            PdfError::RepeatedKey("/T".into()),
            "a dictionary has /T twice",
        ),
    ] {
        assert_eq!(Error::Pdf(error).to_string(), text);
    }
}
