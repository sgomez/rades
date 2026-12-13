//! PDFs made to exhaust or crash a reader.

mod common;

use common::pades::RSA_SHA256;
use common::pdf::{PdfBuilder, one_page, replace};
use proptest::prelude::*;
use rades::Error;
use rades::pades::{Document, Options, PdfError};

fn error(bytes: &[u8]) -> PdfError {
    match Document::open(bytes) {
        Err(Error::Pdf(error)) => error,
        Err(error) => panic!("not a pdf error: {error}"),
        Ok(_) => panic!("the pdf opened"),
    }
}

const FORM: &str = "/AcroForm << /Fields [4 0 R] >>";

#[test]
fn a_loop_of_cross_reference_sections_is_an_error() {
    let pdf = one_page("", &[]);
    let older = pdf.section();
    let link = |to: usize| format!("/Root 1 0 R /Prev {to:04}");

    let itself = replace(&pdf.clone().build(), "/Root 1 0 R", &link(older));
    let offset = older as u64;
    assert_eq!(error(&itself), PdfError::XrefLoop { offset });

    let first = replace(&pdf.build(), "/Root 1 0 R", &link(0));
    let newest = first.len();
    let first = replace(&first, "/Prev 0000", &format!("/Prev {newest:04}"));
    let second = format!(
        "xref\n0 0\ntrailer\n<< /Size 4 {} >>\nstartxref\n{newest}\n%%EOF\n",
        link(older)
    );
    let offset = newest as u64;
    let both = [&first[..], second.as_bytes()].concat();
    assert_eq!(error(&both), PdfError::XrefLoop { offset });
}

#[test]
fn a_loop_of_references_is_an_error() {
    for (object, objects) in [
        (4, vec![(4, "4 0 R")]),
        (4, vec![(4, "5 0 R"), (5, "4 0 R")]),
        (4, vec![(4, "<< /T (A) /Kids [4 0 R] >>")]),
        (
            4,
            vec![
                (4, "<< /T (A) /Kids [5 0 R] >>"),
                (5, "<< /T (B) /Kids [4 0 R] >>"),
            ],
        ),
        (
            5,
            vec![(4, "<< /T (A) /Kids [5 0 R 5 0 R] >>"), (5, "<< /T (B) >>")],
        ),
    ] {
        let pdf = one_page(FORM, &objects).build();
        assert_eq!(
            error(&pdf),
            PdfError::ReferenceLoop { object },
            "{objects:?}"
        );
    }
}

#[test]
fn nesting_has_a_limit() {
    for (open, inner, close) in [("[", "", "]"), ("<< /A ", "1", " >>")] {
        // The dictionary of the field is one level more.
        let nested = |levels: usize| {
            let value = [&open.repeat(levels), inner, &close.repeat(levels)].concat();
            let field = format!("<< /FT /Sig /T (A) /X {value} >>");
            one_page(FORM, &[(4, &field)]).build()
        };
        assert!(Document::open(&nested(63)).is_ok());
        let expected = PdfError::Limit("the nesting of objects");
        assert_eq!(error(&nested(64)), expected);
        assert_eq!(error(&nested(100_000)), expected);
    }
}

/// `levels` objects from number 4, each made from the number of the next one, and then `last`.
fn chain(levels: u32, link: impl Fn(u32) -> String, last: &str) -> Vec<u8> {
    let mut pdf = PdfBuilder::new("1.7").object(1, &format!("<< /Type /Catalog {FORM} >>"));
    for number in 4..4 + levels {
        pdf = pdf.object(number, &link(number + 1));
    }
    pdf.object(4 + levels, last).table("/Root 1 0 R").build()
}

#[test]
fn chains_of_references_and_of_fields_have_a_limit() {
    let last = "<< /FT /Sig /T (Last) >>";
    let references = |levels| chain(levels, |next| format!("{next} 0 R"), last);
    assert!(Document::open(&references(63)).is_ok());
    let expected = PdfError::Limit("the length of a chain of references");
    assert_eq!(error(&references(64)), expected);

    let fields = |levels| {
        let link = |next| format!("<< /T (A) /Kids [{next} 0 R] >>");
        chain(levels, link, last)
    };
    assert!(Document::open(&fields(63)).is_ok());
    let expected = PdfError::Limit("the nesting of fields");
    assert_eq!(error(&fields(64)), expected);
    assert_eq!(error(&fields(20_000)), expected);
}

#[test]
fn object_numbers_have_a_limit() {
    let with_table = |subsection: &str| {
        let at = one_page("", &[]).len();
        let tail = format!(
            "xref\n{subsection}\ntrailer\n<< /Size 9 /Root 1 0 R >>\nstartxref\n{at}\n%%EOF\n"
        );
        one_page("", &[]).raw(&tail).build()
    };
    let expected = PdfError::Limit("the number of objects");
    for subsection in [
        "0 8388609",
        "8388608 1",
        "4294967296 1",
        "18446744073709551615 18446744073709551615",
    ] {
        assert_eq!(error(&with_table(subsection)), expected, "{subsection}");
    }
    let within = error(&with_table("0 8388608"));
    assert!(matches!(within, PdfError::Syntax { .. }));
}

#[test]
fn what_many_fields_share_is_not_read_without_limit() {
    let long = "A".repeat(1 << 20);
    let kids: Vec<u32> = (100..300).collect();
    let references: Vec<String> = kids.iter().map(|n| format!("{n} 0 R")).collect();
    let references = references.join(" ");
    let signature = format!("<< /SubFilter /X /Contents ({long}) >>");
    for (shared, parent, kid) in [
        (format!("({long})"), "/T (A)", "/T 5 0 R"),
        ("1".into(), &format!("/T ({long})"), "/T (B)"),
        (signature.clone(), "/T (A) /V 5 0 R", "/T (B)"),
        ("1".into(), &format!("/T (A) /V {signature}"), "/T (B)"),
    ] {
        let parent = format!("<< /FT /Sig {parent} /Kids [{references}] >>");
        let mut pdf = PdfBuilder::new("1.7")
            .object(1, &format!("<< /Type /Catalog {FORM} >>"))
            .object(4, &parent)
            .object(5, &shared);
        for kid_number in &kids {
            pdf = pdf.object(*kid_number, &format!("<< {kid} >>"));
        }
        let bytes = pdf.table("/Root 1 0 R").build();
        let expected = PdfError::Limit("the bytes read from objects");
        assert_eq!(error(&bytes), expected, "{kid}");
    }
}

#[test]
fn trailers_inside_trailers_are_not_read_without_limit() {
    let sections = 4_000;
    let pad = " ".repeat(1 << 20);
    let mut bytes = b"%PDF-1.7\n".to_vec();
    let link = |prev: usize| format!("xref\ntrailer<</Size 1 /Prev {prev:08}/X(");
    let length = link(0).len();
    for _ in 0..sections {
        let next = bytes.len() + length;
        bytes.extend(link(next).bytes());
    }
    bytes.extend(pad.bytes());
    bytes.extend(")>>".repeat(sections).bytes());
    bytes.extend(b"\nstartxref\n9\n%%EOF\n");
    let expected = PdfError::Limit("the bytes read from objects");
    assert_eq!(error(&bytes), expected);
}

fn samples() -> Vec<Vec<u8>> {
    let pdf = one_page(
        "/Version /1.7 /AcroForm 4 0 R",
        &[
            (4, "<< /Fields 5 0 R >>"),
            (5, "[6 0 R 7 0 R]"),
            (6, "<< /T (Parties) /FT /Sig /Kids [8 0 R] >>"),
            (7, "<< /T <FEFF00D1> /FT /Sig /V 9 0 R >>"),
            (8, "<< /T (Buyer\\051) /Parent 6 0 R >>"),
            (
                9,
                "<< /Type /Sig /SubFilter /ETSI.CAdES.detached /ByteRange [0 9 20 9] /Contents <3000> >>",
            ),
        ],
    );
    let updated = pdf
        .clone()
        .object(8, "<< /T (Seller) /V 9 0 R >>")
        .table("/Root 1 0 R");
    let linearized = common::pdf::linearized(&[
        (
            1,
            "<< /Type /Catalog /Pages 3 0 R /AcroForm << /Fields [2 0 R] >> >>",
        ),
        (2, "<< /FT /Sig /T (First) /V << /Contents (\\000) >> >>"),
        (3, "<< /Type /Page >>"),
    ]);
    vec![pdf.build(), updated.build(), linearized.build()]
}

#[derive(Debug, Clone)]
enum Change {
    Set(u8),
    Insert(Vec<u8>),
    Remove(usize),
    Repeat(usize),
}

fn change() -> impl Strategy<Value = Change> {
    let text = prop::sample::select(vec![
        "<<",
        ">>",
        "[",
        "]",
        "(",
        ")",
        "<",
        "/",
        "#",
        "%",
        "0",
        "9",
        "-1",
        "99999999999999999999",
        " 4 0 R ",
        " 6 0 R ",
        "null",
        "/Kids",
        "/Prev 9",
        "xref",
        "trailer",
        "stream",
        "endobj",
    ]);
    prop_oneof![
        any::<u8>().prop_map(Change::Set),
        text.prop_map(|text| Change::Insert(text.into())),
        (1..40usize).prop_map(Change::Remove),
        (1..200usize).prop_map(Change::Repeat),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2_000))]

    #[test]
    fn a_mutated_pdf_never_panics(
        sample in 0..3usize,
        changes in prop::collection::vec((any::<prop::sample::Index>(), change()), 1..6),
    ) {
        let mut bytes = samples().swap_remove(sample);
        for (at, change) in changes {
            let at = at.index(bytes.len());
            match change {
                Change::Set(byte) => bytes[at] = byte,
                Change::Insert(text) => drop(bytes.splice(at..at, text)),
                Change::Remove(count) => drop(bytes.drain(at..bytes.len().min(at + count))),
                Change::Repeat(count) => {
                    let part = bytes[at..bytes.len().min(at + count)].to_vec();
                    drop(bytes.splice(at..at, part));
                }
            }
        }
        if let Ok(document) = Document::open(&bytes) {
            let _ = common::pades::pending(&bytes, "signer-rsa", RSA_SHA256, &Options::default());
            for field in document.signature_fields() {
                let _ = field.signature().map(|s| (s.kind(), s.contents().len()));
            }
        }
    }
}
