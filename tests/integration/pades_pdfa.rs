//! The part and conformance level of PDF/A that a PDF declares in the XMP metadata of its catalog.

use crate::common;

use common::deflate::{wrap, zlib};
use common::encrypted::Encrypted;
use common::pdf::PdfBuilder;
use rades::Error;
use rades::pades::{Document, PdfError};

const PDFAID: &str = "http://www.aiim.org/pdfa/ns/id/";

fn xmp(description: &str) -> String {
    format!(
        "<?xpacket begin=\"\u{feff}\" id=\"W5M0MpCehiHzreSzNTczkc9d\"?>\n\
         <x:xmpmeta xmlns:x=\"adobe:ns:meta/\">\
         <rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\">{description}\
         </rdf:RDF></x:xmpmeta>\n<?xpacket end=\"w\"?>"
    )
}

/// A PDF whose metadata stream, object 4, has `dict` besides its length and this `data`.
fn with_metadata(dict: &str, data: &[u8]) -> Vec<u8> {
    PdfBuilder::new("1.7")
        .object(1, "<< /Type /Catalog /Pages 2 0 R /Metadata 4 0 R >>")
        .object(2, "<< /Type /Pages /Kids [] /Count 0 >>")
        .stream(4, &format!("/Type /Metadata /Subtype /XML {dict}"), data)
        .table("/Root 1 0 R")
        .build()
}

fn declared(bytes: &[u8]) -> Option<(u8, Option<char>)> {
    let document = Document::open(bytes).unwrap();
    let found = document.pdfa().unwrap();
    found.map(|pdfa| (pdfa.part(), pdfa.conformance()))
}

fn plain(description: &str) -> Option<(u8, Option<char>)> {
    declared(&with_metadata("", xmp(description).as_bytes()))
}

fn elements(part: &str, rest: &str) -> String {
    format!(
        "<rdf:Description rdf:about=\"\" xmlns:pdfaid=\"{PDFAID}\">\
         <pdfaid:part>{part}</pdfaid:part>{rest}</rdf:Description>"
    )
}

#[test]
fn each_part_and_level_is_read_from_elements() {
    for (part, rest, expected) in [
        (
            "1",
            "<pdfaid:conformance>B</pdfaid:conformance>",
            (1, Some('B')),
        ),
        (
            "1",
            "<pdfaid:conformance>A</pdfaid:conformance>",
            (1, Some('A')),
        ),
        (
            "2",
            "<pdfaid:conformance>U</pdfaid:conformance>",
            (2, Some('U')),
        ),
        (
            "3",
            "<pdfaid:conformance>B</pdfaid:conformance>",
            (3, Some('B')),
        ),
        ("4", "<pdfaid:rev>2020</pdfaid:rev>", (4, None)),
        (
            "4",
            "<pdfaid:conformance>F</pdfaid:conformance>",
            (4, Some('F')),
        ),
    ] {
        assert_eq!(plain(&elements(part, rest)), Some(expected), "{part}{rest}");
    }
}

#[test]
fn attributes_are_read_as_elements_are() {
    let description = format!(
        "<rdf:Description rdf:about=\"\" xmlns:pdfaid=\"{PDFAID}\" pdfaid:part=\"2\" \
         pdfaid:conformance='B'/>"
    );
    assert_eq!(plain(&description), Some((2, Some('B'))));
}

#[test]
fn the_prefix_of_the_schema_is_whatever_the_file_binds() {
    let description = format!(
        "<rdf:Description rdf:about=\"\" xmlns:aid=\"{PDFAID}\"><aid:part>3</aid:part>\
         <aid:conformance>B</aid:conformance></rdf:Description>"
    );
    assert_eq!(plain(&description), Some((3, Some('B'))));
}

#[test]
fn a_part_of_another_schema_is_not_a_declaration() {
    let description = "<rdf:Description rdf:about=\"\" xmlns:pdfaid=\"urn:other\">\
                       <pdfaid:part>2</pdfaid:part></rdf:Description>";
    assert_eq!(plain(description), None);
}

#[test]
fn metadata_with_no_declaration_gives_none() {
    assert_eq!(plain("<rdf:Description rdf:about=\"\"/>"), None);
    assert_eq!(plain(&elements("two", "")), None);
}

#[test]
fn a_catalog_with_no_metadata_gives_none() {
    let bytes = PdfBuilder::new("1.7")
        .object(1, "<< /Type /Catalog >>")
        .table("/Root 1 0 R")
        .build();
    assert_eq!(declared(&bytes), None);
}

#[test]
fn flate_metadata_is_read() {
    let text = xmp(&elements("2", "<pdfaid:conformance>B</pdfaid:conformance>"));
    let bytes = with_metadata("/Filter /FlateDecode", &zlib(text.as_bytes()));
    assert_eq!(declared(&bytes), Some((2, Some('B'))));
    let bytes = with_metadata("/Filter [/FlateDecode]", &zlib(text.as_bytes()));
    assert_eq!(declared(&bytes), Some((2, Some('B'))));
}

#[test]
fn metadata_that_cannot_be_read_fails_the_query_but_not_the_opening() {
    let text = xmp(&elements("2", ""));
    for (dict, data, expected) in [
        (
            "/Filter /LZWDecode",
            text.as_bytes().to_vec(),
            PdfError::UnsupportedFilter("LZWDecode".to_owned()),
        ),
        (
            "/Filter /FlateDecode",
            b"not deflated".to_vec(),
            PdfError::DamagedStream("its compressed data"),
        ),
        (
            "/Filter /FlateDecode",
            wrap(&[7], b""),
            PdfError::DamagedStream("its compressed data"),
        ),
    ] {
        let bytes = with_metadata(dict, &data);
        let document = Document::open(&bytes).unwrap();
        assert_eq!(document.pdfa().unwrap_err(), expected, "{dict}");
    }
}

#[test]
fn metadata_that_is_not_a_stream_fails_the_query() {
    let bytes = PdfBuilder::new("1.7")
        .object(1, "<< /Type /Catalog /Metadata 4 0 R >>")
        .object(4, "<< /Type /Metadata >>")
        .table("/Root 1 0 R")
        .build();
    let document = Document::open(&bytes).unwrap();
    assert_eq!(
        document.pdfa().unwrap_err(),
        PdfError::Syntax {
            offset: 97,
            expected: "stream"
        }
    );
}

#[test]
fn an_encrypted_pdf_answers_none_though_its_metadata_declares_a_part() {
    let file = Encrypted::new("aes-128-clear-metadata");
    let text = xmp(&elements("2", "<pdfaid:conformance>B</pdfaid:conformance>"));
    let metadata = format!(
        "<< /Type /Metadata /Subtype /XML /Length {} >>\nstream\n{text}\nendstream",
        text.len()
    );
    let bytes = file.with_objects(&[
        (12, "<< /Type /Catalog /Metadata 90 0 R >>"),
        (90, &metadata),
    ]);
    let document = Document::open_with_password(&bytes, "user").unwrap();
    assert!(document.is_encrypted());
    assert_eq!(document.pdfa().unwrap(), None);
}

#[test]
fn the_error_is_a_pdf_error() {
    let bytes = with_metadata("/Filter /LZWDecode", b"");
    let document = Document::open(&bytes).unwrap();
    let error = Error::from(document.pdfa().unwrap_err());
    assert!(matches!(error, Error::Pdf(_)));
}
