//! Signing PDFs whose cross-reference sections are streams or hybrids, and linearized ones.

mod common;

use common::assert_golden;
use common::pades::{RSA_SHA256, pending, sign};
use common::pdf::streams::{Coding, linearized_streams};
use common::pdf::{PdfBuilder, linearized, one_page, replace};
use rades::SignatureValue;
use rades::pades::{Document, Options, PdfError};

const ROOT: &str = "/Root 1 0 R";
const CONTAINER: u32 = 8;

#[derive(Debug, Clone, Copy, PartialEq)]
enum Section {
    Table,
    Stream,
    Hybrid,
}

/// `objects` in a PDF that ends in this kind of section, those in `packed` in an object stream.
/// Every kind uses the same object numbers.
fn document(section: Section, coding: Coding, packed: &[u32], objects: &[(u32, &str)]) -> Vec<u8> {
    let (packed, plain): (Vec<_>, Vec<_>) = objects
        .iter()
        .partition(|(number, _)| packed.contains(number));
    let mut pdf = PdfBuilder::new("1.7");
    for (number, body) in plain {
        pdf = pdf.object(number, body);
    }
    pdf = if packed.is_empty() {
        pdf.object(CONTAINER, "null")
    } else {
        pdf.pack(CONTAINER, coding, &packed)
    };
    let pdf = match section {
        Section::Table => pdf.object(CONTAINER + 1, "null").table(ROOT),
        Section::Stream => pdf.xref_stream(coding, ROOT),
        Section::Hybrid => pdf.hybrid(coding, ROOT),
    };
    pdf.build()
}

/// Signs with a value that verifies nothing, which is faster.
fn fill(pdf: &[u8]) -> Vec<u8> {
    let pending = pending(pdf, "signer-rsa", RSA_SHA256, &Options::default()).unwrap();
    let value = SignatureValue::new(vec![1; 384]);
    pending.complete(&[value]).unwrap()
}

fn field_names(pdf: &[u8]) -> Vec<String> {
    let document = Document::open(pdf).unwrap();
    let fields = document.signature_fields().iter();
    fields.map(|field| field.name().to_owned()).collect()
}

fn find(bytes: &[u8], text: &str) -> usize {
    let mut windows = bytes.windows(text.len());
    windows.position(|w| w == text.as_bytes()).unwrap()
}

/// The body of an object of a revision, if it has that object.
fn object(revision: &[u8], number: u32) -> Option<String> {
    let text = String::from_utf8_lossy(revision);
    let text = format!("\n{text}");
    let (_, body) = text.split_once(&format!("\n{number} 0 obj\n"))?;
    Some(body.split_once("\nendobj").unwrap().0.to_owned())
}

#[test]
fn the_catalog_the_form_and_the_page_may_be_in_object_streams() {
    let forms = [
        "",
        "/AcroForm << /Fields [7 0 R] >>",
        "/AcroForm << /Fields 5 0 R >>",
        "/AcroForm 4 0 R",
    ];
    let fields = ["", "/Fields [7 0 R]", "/Fields 5 0 R"];
    let annotations = ["", "/Annots [7 0 R]", "/Annots 6 0 R"];
    for form in forms {
        for fields in if form.ends_with('R') {
            &fields[..]
        } else {
            &[""]
        } {
            for annotations in annotations {
                let catalog = format!("<< /Type /Catalog /Pages 2 0 R {form} >>");
                let page = format!("<< /Type /Page /Parent 2 0 R {annotations} >>");
                let form = format!("<< {fields} >>");
                let objects = [
                    (1, catalog.as_str()),
                    (2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>"),
                    (3, &page),
                    (4, &form),
                    (5, "[7 0 R]"),
                    (6, "[7 0 R]"),
                    (7, "<< /FT /Sig /T (Empty) >>"),
                ];
                assert_places(&objects);
            }
        }
    }
}

/// Checks that signing writes the same objects wherever `objects` are.
fn assert_places(objects: &[(u32, &str)]) {
    let table = document(Section::Table, Coding::Plain, &[], objects);
    let classic = fill(&table);
    for (section, coding) in [
        (Section::Stream, Coding::Plain),
        (Section::Stream, Coding::Png),
        (Section::Hybrid, Coding::Flate),
    ] {
        for packed in [
            &[][..],
            &[1],
            &[3],
            &[4],
            &[1, 3],
            &[1, 4],
            &[3, 4],
            &[1, 3, 4],
            &[1, 2, 3, 4, 5, 6, 7],
            &[2, 3, 4, 5, 6, 7],
        ] {
            // The catalog of a hybrid may not be hidden (ISO 32000-1, section 7.5.8.4).
            if section == Section::Hybrid && packed.contains(&1) {
                continue;
            }
            let case = format!("{section:?} {coding:?} {packed:?} {objects:?}");
            let pdf = document(section, coding, packed, objects);
            let signed = fill(&pdf);
            assert!(signed.starts_with(&pdf), "{case}");
            assert_eq!(field_names(&signed), field_names(&classic), "{case}");
            for number in (1..=9).chain([11]) {
                assert_eq!(
                    object(&signed[pdf.len()..], number),
                    object(&classic[table.len()..], number),
                    "{number} of {case}"
                );
            }
        }
    }
}

const BLANK: [(u32, &str); 3] = [
    (1, "<< /Type /Catalog /Pages 2 0 R >>"),
    (2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>"),
    (
        3,
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Resources << >> >>",
    ),
];

#[test]
fn after_a_cross_reference_stream_the_revision_ends_in_an_uncompressed_one() {
    for coding in Coding::ALL {
        let pdf = PdfBuilder::new("1.7").pack(CONTAINER, coding, &BLANK);
        let pdf = pdf.xref_stream(
            coding,
            "/Root 1 0 R /Info 2 0 R /ID [(first) (second)] \
             /DL 9 /F (file) /FFilter /LZWDecode /FDecodeParms << >>",
        );
        let previous = pdf.section();
        let pdf = pdf.build();
        let signed = fill(&pdf);

        let offset = |text: &str| pdf.len() + find(&signed[pdf.len()..], text);
        let section = offset("12 0 obj\n");
        let row = |offset: usize| {
            let offset = u32::try_from(offset).unwrap().to_be_bytes();
            [&[1, 0][..], &offset, &[0, 0]].concat()
        };
        let rows = ["1 0 obj", "3 0 obj", "10 0 obj", "11 0 obj", "12 0 obj"];
        let rows = rows.map(|text| row(offset(text))).concat();

        let text = String::from_utf8_lossy(&signed[section..]).into_owned();
        let second = text.split_once("(first) ").unwrap().1;
        let second = second.split_once(']').unwrap().0;
        assert_eq!(second.len(), 34, "{second}");
        let dict = format!(
            "12 0 obj\n<< /Type /XRef /Root 1 0 R /Info 2 0 R /Size 13 /Prev {previous} \
             /ID [(first) {second}] /W [1 5 2] /Index [1 1 3 1 10 3] /Length 40 >>\nstream\n"
        );
        let end = format!("\nendstream\nendobj\nstartxref\n{section}\n%%EOF\n");
        let expected = [dict.as_bytes(), &rows, end.as_bytes()].concat();
        assert_eq!(text, String::from_utf8_lossy(&expected), "{coding:?}");
        assert!(signed[section..] == expected);
    }
}

#[test]
fn after_a_hybrid_the_revision_ends_in_a_table() {
    let pdf = PdfBuilder::new("1.7")
        .object(1, BLANK[0].1)
        .pack(CONTAINER, Coding::Flate, &BLANK[1..])
        .hybrid(Coding::Flate, ROOT);
    let previous = pdf.section();
    let pdf = pdf.build();
    let signed = fill(&pdf);
    let text = String::from_utf8_lossy(&signed[pdf.len()..]).into_owned();
    assert!(text.contains("\nxref\n1 1\n"), "{text}");
    let (_, trailer) = text.split_once("trailer\n").unwrap();
    let (trailer, _) = trailer.split_once("\nstartxref").unwrap();
    let expected = format!("<< /Root 1 0 R /Size 12 /Prev {previous} >>");
    assert_eq!(trailer, expected);
}

#[test]
fn the_newest_section_decides_the_kind_and_not_its_trailer() {
    let stream = PdfBuilder::new("1.7").pack(CONTAINER, Coding::Flate, &BLANK);
    let stream = stream.xref_stream(Coding::Flate, ROOT);
    let table = one_page("", &[]);
    for (pdf, is_stream) in [
        (stream.clone().table(ROOT), false),
        (table.clone().table("/Root 1 0 R /Type /XRef"), false),
        (table.xref_stream(Coding::Flate, ROOT), true),
    ] {
        let pdf = pdf.build();
        let signed = fill(&pdf);
        let text = String::from_utf8_lossy(&signed[pdf.len()..]).into_owned();
        assert_eq!(text.contains("\ntrailer\n"), !is_stream, "{text}");
        assert_eq!(field_names(&signed), ["Signature1"]);
    }
}

#[test]
fn a_signed_pdf_can_be_signed_again() {
    for section in [Section::Stream, Section::Hybrid] {
        let pdf = document(section, Coding::Png, &[2, 3], &BLANK);
        let once = fill(&pdf);
        let twice = fill(&once);
        assert!(twice.starts_with(&once));
        assert_eq!(field_names(&twice), ["Signature1", "Signature2"]);
    }
}

#[test]
fn the_number_of_the_cross_reference_stream_counts_against_the_limit() {
    let pdf = PdfBuilder::new("1.7").pack(CONTAINER, Coding::Plain, &BLANK);
    let pdf = pdf.xref_stream(Coding::Plain, ROOT).build();
    // The signature and the field take the last two numbers.
    let full = replace(&pdf, "/Size 10", "/Size 8388606");
    let error = pending(&full, "signer-rsa", RSA_SHA256, &Options::default()).err();
    let limit = PdfError::Limit("the number of objects");
    assert_eq!(error, Some(limit.into()));
    fill(&replace(&pdf, "/Size 10", "/Size 8388605"));
}

/// The blank page linearized, with tables and with streams.
fn linearized_pages() -> [(&'static str, Vec<u8>); 2] {
    [
        ("linearized", linearized(&BLANK).build()),
        (
            "linearized-xref-stream",
            linearized_streams(Coding::Plain, &BLANK),
        ),
    ]
}

#[test]
fn a_linearized_pdf_gets_a_revision_after_its_first_section() {
    for (name, pdf) in linearized_pages() {
        let first = PdfBuilder::new("1.7").len();
        let signed = fill(&pdf);
        assert!(signed.starts_with(&pdf), "{name}");
        let text = String::from_utf8_lossy(&signed[pdf.len()..]).into_owned();
        assert!(text.contains(&format!(" /Prev {first} ")), "{text}");
        assert_eq!(text.contains("\ntrailer\n"), name == "linearized");
        assert_eq!(field_names(&signed), ["Signature1"]);
    }
}

#[test]
fn every_structure_matches_its_golden_vector() {
    let form = [
        (1, "<< /Type /Catalog /Pages 2 0 R /AcroForm 4 0 R >>"),
        BLANK[1],
        BLANK[2],
        (4, "<< /Fields [] >>"),
    ];
    let (stream, hybrid) = (Section::Stream, Section::Hybrid);
    let files = [
        ("xref-stream", document(stream, Coding::Flate, &[], &form)),
        (
            "xref-stream-predictor",
            document(stream, Coding::Png, &[], &form),
        ),
        (
            "object-stream",
            document(stream, Coding::Plain, &[1, 2, 3, 4], &form),
        ),
        (
            "object-stream-predictor",
            document(stream, Coding::Png, &[1, 2, 3, 4], &form),
        ),
        ("hybrid", document(hybrid, Coding::Flate, &[2, 3, 4], &form)),
    ];
    for (name, pdf) in files.into_iter().chain(linearized_pages()) {
        let signed = sign(&pdf, &Options::default());
        assert_golden(&format!("pades/bb-{name}.pdf"), &signed);
        let (part, from, to) = match name {
            "xref-stream" => ("section", "/Size 13 ", "/Size 14 "),
            "hybrid" => ("trailer", "/Size 12 ", "/Size 13 "),
            "object-stream" => ("content", "/Count 1", "/Count 2"),
            "linearized" | "linearized-xref-stream" => ("content", "/Count 1", "/Count 2"),
            _ => continue,
        };
        let tampered = replace(&signed, from, to);
        assert_golden(&format!("pades/bb-{name}-tampered-{part}.pdf"), &tampered);
    }
}
