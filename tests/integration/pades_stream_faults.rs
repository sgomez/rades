//! The error of each fault in a cross-reference or object stream.

use crate::common;

use common::deflate::{wrap, zlib};
use common::pdf::streams::Coding;
use common::pdf::{PdfBuilder, replace};
use rades::Error;
use rades::pades::{Document, PdfError};

fn error(bytes: &[u8]) -> PdfError {
    match Document::open(bytes) {
        Err(Error::Pdf(error)) => error,
        Err(error) => panic!("not a pdf error: {error}"),
        Ok(_) => panic!("the pdf opened"),
    }
}

const ROOT: &str = "/Root 1 0 R";
const CATALOG: &str = "<< /Type /Catalog /AcroForm << /Fields [5 0 R] >> >>";
const FIELD: &str = "<< /FT /Sig /T (First) >>";

fn unsupported(filter: &str) -> PdfError {
    PdfError::UnsupportedFilter(filter.to_owned())
}

/// The faults of the filters, which are the same in both kinds of stream.
fn filters() -> Vec<(&'static str, Vec<u8>, PdfError)> {
    const FLATE: &str = "/Filter /FlateDecode";
    let damaged = PdfError::DamagedStream("its compressed data");
    let good = zlib(b"some data");
    let mut wrong_checksum = good.clone();
    *wrong_checksum.last_mut().unwrap() ^= 1;
    let short = good[..good.len() - 5].to_vec();
    vec![
        ("/Filter /LZWDecode", vec![], unsupported("LZWDecode")),
        (
            "/Filter [/Crypt /FlateDecode]",
            vec![],
            unsupported("Crypt"),
        ),
        (
            "/Filter [/FlateDecode /ASCIIHexDecode]",
            good.clone(),
            unsupported("ASCIIHexDecode"),
        ),
        (
            "/Filter /FlateDecode /DecodeParms << /Predictor 2 >>",
            good.clone(),
            unsupported("FlateDecode with /Predictor 2"),
        ),
        ("/Filter 1", vec![], PdfError::InvalidEntry("/Filter")),
        (
            "/Filter /FlateDecode /DecodeParms 1",
            good.clone(),
            PdfError::InvalidEntry("/DecodeParms"),
        ),
        (
            "/Filter /FlateDecode /DecodeParms << /Predictor 12 /Columns 4 >>",
            good,
            PdfError::DamagedStream("its png rows"),
        ),
        (FLATE, vec![], damaged.clone()),
        (FLATE, b"not deflated".to_vec(), damaged.clone()),
        (FLATE, short, damaged.clone()),
        (FLATE, wrong_checksum, damaged.clone()),
        (FLATE, wrap(&[7], b""), damaged),
    ]
}

/// A PDF whose only cross-reference section is the stream number 6.
fn with_section(dict: &str, data: &[u8]) -> Vec<u8> {
    let pdf = PdfBuilder::new("1.7").object(1, CATALOG);
    let at = pdf.len();
    let pdf = pdf.stream(6, &format!("/Type /XRef {dict} {ROOT}"), data);
    pdf.raw(&format!("startxref\n{at}\n%%EOF\n")).build()
}

/// A PDF whose only field is in the object stream number 8.
fn with_container(dict: &str, data: &[u8]) -> Vec<u8> {
    let pdf = PdfBuilder::new("1.7").object(1, CATALOG);
    let pdf = pdf.stream(8, dict, data).packed(8, &[5]);
    pdf.xref_stream(Coding::Plain, ROOT).build()
}

#[test]
fn each_fault_of_a_filter_has_its_error() {
    for (filter, data, expected) in filters() {
        let section = with_section(&format!("/Size 2 /W [1 1 1] {filter}"), &data);
        assert_eq!(error(&section), expected, "cross-reference {filter}");
        let container = with_container(&format!("/Type /ObjStm /N 1 /First 4 {filter}"), &data);
        assert_eq!(error(&container), expected, "object stream {filter}");
    }
}

#[test]
fn each_fault_of_a_cross_reference_stream_has_its_error() {
    let invalid = PdfError::InvalidEntry;
    let wrong = invalid("cross-reference stream");
    let objects = PdfError::Limit("the number of objects");
    for (dict, data, expected) in [
        ("/Size 2", &[][..], PdfError::MissingEntry("/W")),
        ("/Size 2 /W 1", &[], invalid("/W")),
        ("/Size 2 /W [1 1]", &[], invalid("/W")),
        ("/Size 2 /W [1 1 1 1]", &[], invalid("/W")),
        ("/Size 2 /W [1 -1 1]", &[], invalid("/W")),
        ("/Size 2 /W [1 /A 1]", &[], invalid("/W")),
        ("/Size 2 /W [0 0 0]", &[], invalid("/W")),
        ("/Size 2 /W [9 1 1]", &[], invalid("/W")),
        ("/Size 2 /W [1 9 1]", &[], invalid("/W")),
        ("/Size 2 /W [1 1 9]", &[], invalid("/W")),
        ("/W [1 1 1]", &[], PdfError::MissingEntry("/Size")),
        ("/W [1 1 1] /Index []", &[], PdfError::MissingEntry("/Size")),
        ("/Size -1 /W [1 1 1]", &[], invalid("/Size")),
        ("/Size 1 /W [1 1 1] /Index 1", &[], invalid("/Index")),
        ("/Size 1 /W [1 1 1] /Index [0]", &[], invalid("/Index")),
        // Too few rows, a row cut short, and one too many.
        ("/Size 2 /W [1 1 1]", &[0; 3], wrong.clone()),
        ("/Size 2 /W [1 1 1]", &[0; 5], wrong.clone()),
        ("/Size 2 /W [1 1 1]", &[0; 9], wrong.clone()),
        (
            "/Size 2 /W [1 1 1] /Index [0 1 0 1]",
            &[0; 6],
            wrong.clone(),
        ),
        // A generation, the number of a stream and one of those of a type that are too large.
        ("/Size 1 /W [1 0 3]", &[1, 1, 0, 0], wrong.clone()),
        ("/Size 1 /W [1 5 0]", &[2, 1, 0, 0, 0, 0], wrong),
        (
            "/Size 9 /W [1 1 1] /Index [0 8388609]",
            &[],
            objects.clone(),
        ),
        (
            "/Size 9 /W [1 1 1] /Index [4294967296 1]",
            &[],
            objects.clone(),
        ),
        ("/Size 9999999 /W [1 1 1]", &[], objects),
    ] {
        assert_eq!(error(&with_section(dict, data)), expected, "{dict}");
    }
}

#[test]
fn each_fault_of_an_object_stream_has_its_error() {
    let invalid = PdfError::InvalidEntry;
    let syntax = |offset, expected| PdfError::StreamSyntax {
        stream: 8,
        offset,
        expected,
    };
    let misplaced = PdfError::MisplacedObject { object: 5 };
    let field = format!("5 0 {FIELD}");
    let good = field.as_str();
    for (dict, data, expected) in [
        ("/N 1 /First 4", good, invalid("object stream")),
        ("/Type /XRef /N 1 /First 4", good, invalid("object stream")),
        ("/Type /ObjStm /First 4", good, PdfError::MissingEntry("/N")),
        ("/Type /ObjStm /N 1", good, PdfError::MissingEntry("/First")),
        ("/Type /ObjStm /N -1 /First 4", good, invalid("/N")),
        ("/Type /ObjStm /N 1 /First /4", good, invalid("/First")),
        // A reference to nothing, and one to an object of the stream itself.
        ("/Type /ObjStm /N 7 0 R /First 4", good, invalid("/N")),
        ("/Type /ObjStm /N 5 0 R /First 4", good, invalid("/N")),
        ("/Type /ObjStm /N 0 /First 4", good, misplaced.clone()),
        ("/Type /ObjStm /N 1 /First 4", "4 0 null", misplaced),
        ("/Type /ObjStm /N 2 /First 4", good, syntax(4, "a number")),
        (
            "/Type /ObjStm /N 1 /First 99",
            good,
            syntax(99, "an object"),
        ),
        (
            "/Type /ObjStm /N 1 /First 4",
            "5 0 << /T /#4 >>",
            syntax(11, "two hexadecimal digits after #"),
        ),
        (
            "/Type /ObjStm /N 1 /First 4",
            "4294967296 0 null",
            invalid("object stream"),
        ),
    ] {
        let bytes = with_container(dict, data.as_bytes());
        assert_eq!(error(&bytes), expected, "{dict} {data}");
    }
}

#[test]
fn an_object_stream_must_be_an_object_of_its_own() {
    let packed = |container: u32, objects: &[u32]| {
        let pdf = PdfBuilder::new("1.7").object(1, CATALOG).object(4, "[]");
        let pdf = pdf.packed(container, objects);
        error(&pdf.xref_stream(Coding::Plain, ROOT).build())
    };
    let misplaced = |object| PdfError::MisplacedObject { object };
    assert_eq!(packed(4, &[5]), PdfError::InvalidEntry("object stream"));
    assert_eq!(packed(9, &[5]), misplaced(9));
    assert_eq!(packed(5, &[5]), misplaced(5));
}

#[test]
fn the_data_of_a_stream_must_be_where_the_dictionary_says() {
    let data = format!("5 0 {FIELD}");
    let build = |length: &str| {
        let dict = format!("/Type /ObjStm /N 1 /First 4 {length}");
        let pdf = PdfBuilder::new("1.7").object(1, CATALOG);
        let pdf = pdf.open_stream(8, &dict, data.as_bytes());
        let pdf = pdf.raw("\nendstream\nendobj\n").packed(8, &[5]);
        pdf.xref_stream(Coding::Plain, ROOT).build()
    };
    let length = format!("/Length {}", data.len());
    let good = build(&length);
    let find = |bytes: &[u8], text: &str| {
        let at = bytes.windows(text.len());
        at.enumerate()
            .find(|(_, w)| *w == text.as_bytes())
            .unwrap()
            .0
    };
    let start = find(&good, &data);
    let end = start + data.len();
    assert!(Document::open(&good).is_ok());
    let syntax = |offset, expected| PdfError::Syntax { offset, expected };
    let short = format!("/Length {}", data.len() - 3);
    let invalid = PdfError::InvalidEntry("/Length");
    // The files that change here keep their length, so that the offsets stay right.
    let changed = |from: &str, to: &str| {
        assert_eq!(from.len(), to.len());
        replace(&good, &format!("{from}5 0 <<"), &format!("{to}5 0 <<"))
    };
    for (bytes, expected) in [
        (build(""), PdfError::MissingEntry("/Length")),
        (build("/Length -1"), invalid.clone()),
        (build("/Length 99999"), invalid.clone()),
        (build("/Length 9223372036854775807"), invalid.clone()),
        (build("/Length (9)"), invalid.clone()),
        (build("/Length 5 0 R"), invalid),
        (build(&short), syntax(end - 2, "endstream")),
        (
            changed("stream\n", "stream\r"),
            syntax(start - 1, "a line break after stream"),
        ),
        (changed("stream\n", "strexx\n"), syntax(start - 7, "stream")),
        (
            replace(
                &good,
                &format!("{data}\nendstream\nendobj"),
                &format!("{data}\nendstream\nxndobj"),
            ),
            syntax(end + 11, "endobj"),
        ),
    ] {
        assert_eq!(error(&bytes), expected);
    }
}

#[test]
fn a_hybrid_must_point_to_a_cross_reference_stream() {
    let hybrid = |offset: &str| {
        let pdf = PdfBuilder::new("1.7").object(1, CATALOG);
        pdf.table(&format!("{ROOT} /XRefStm {offset}")).build()
    };
    let nothing = PdfError::NoXrefSection { offset: 9 };
    assert_eq!(error(&hybrid("9")), nothing);
    assert_eq!(error(&hybrid("-9")), PdfError::InvalidEntry("/XRefStm"));
    let table = PdfBuilder::new("1.7").object(1, CATALOG).len() as u64;
    let expected = PdfError::NoXrefSection { offset: table };
    assert_eq!(error(&hybrid(&table.to_string())), expected);
}
