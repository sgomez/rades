//! PDFs made to exhaust or crash a reader.

mod common;

use common::deflate::{wrap, zlib};
use common::pades::RSA_SHA256;
use common::pdf::streams::Coding;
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
    let inherited = |entries: &str| format!("/T (A) /V << {entries} >>");
    let field_mdp = format!(
        "/Reference [<< /TransformMethod /FieldMDP \
         /TransformParams << /Action /Include /Fields [({long})] >> >>]"
    );
    let blanks = " ".repeat(1 << 20);
    for (shared, parent, kid) in [
        (format!("({long})"), "/T (A)", "/T 5 0 R"),
        ("1".into(), &format!("/T ({long})"), "/T (B)"),
        (signature.clone(), "/T (A) /V 5 0 R", "/T (B)"),
        ("1".into(), &format!("/T (A) /V {signature}"), "/T (B)"),
        (
            "1".into(),
            &inherited(&format!("/ByteRange [{}]", "1 ".repeat(1 << 19))),
            "/T (B)",
        ),
        (
            "1".into(),
            &inherited(&format!("/Reason ({long})")),
            "/T (B)",
        ),
        (
            "1".into(),
            &inherited(&format!("/SubFilter /{long}")),
            "/T (B)",
        ),
        ("1".into(), &inherited(&field_mdp), "/T (B)"),
        ("1".into(), &"/A 1 ".repeat(1 << 19), "/T (B)"),
        (
            format!("[{}]", "()".repeat(1 << 19)),
            &inherited(
                "/Reference [<< /TransformMethod /FieldMDP \
                 /TransformParams << /Action /Include /Fields 5 0 R >> >>]",
            ),
            "/T (B)",
        ),
        (
            format!("{blanks}!"),
            "/T (A) /V << >>",
            "/T (B) /Lock 5 0 R",
        ),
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
fn references_with_another_generation_are_not_followed_without_limit() {
    let references = "5 1 R ".repeat(100);
    let pdf = PdfBuilder::new("1.7")
        .object(1, &format!("<< /Type /Catalog {FORM} >>"))
        .object(
            4,
            &format!("<< /FT /Sig /V << /ByteRange [{references}] >> >>"),
        );
    let at = pdf.len();
    let pdf = pdf.raw(&" ".repeat(1 << 20)).raw("5 0 obj\n1\nendobj\n");
    let table = pdf.len();
    let offsets = [b"1 0 obj", b"4 0 obj"].map(|header| {
        let bytes = pdf.clone().build();
        bytes.windows(7).position(|w| w == header).unwrap()
    });
    let pdf = pdf.raw(&format!(
        "xref\n1 1\n{:010} 00000 n \n4 2\n{:010} 00000 n \n{at:010} 00000 n \n\
         trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n{table}\n%%EOF\n",
        offsets[0], offsets[1]
    ));
    let expected = PdfError::Limit("the bytes read from objects");
    assert_eq!(error(&pdf.build()), expected);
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

const MIB: usize = 1 << 20;

/// A PDF with one field per size, each in an object stream of that decompressed size.
fn inflating_to(sizes: &[usize]) -> Vec<u8> {
    let count = u32::try_from(sizes.len()).unwrap();
    let references: Vec<_> = (10..10 + count).map(|n| format!("{n} 0 R")).collect();
    let references = references.join(" ");
    let catalog = format!("<< /Type /Catalog /AcroForm << /Fields [{references}] >> >>");
    let mut pdf = PdfBuilder::new("1.7").object(1, &catalog);
    for (field, size) in (10..).zip(sizes) {
        let mut content = format!("{field} 0 << /FT /Sig >>").into_bytes();
        content.resize(*size, b' ');
        let dict = "/Type /ObjStm /N 1 /First 5 /Filter /FlateDecode";
        let pdf_with_stream = pdf.stream(field + 10, dict, &zlib(&content));
        pdf = pdf_with_stream.packed(field + 10, &[field]);
    }
    pdf.xref_stream(Coding::Plain, "/Root 1 0 R").build()
}

#[test]
fn the_decompressed_size_of_a_stream_has_a_limit() {
    let expected = PdfError::Limit("the decompressed size of a stream");
    assert!(Document::open(&inflating_to(&[16 * MIB])).is_ok());
    assert_eq!(error(&inflating_to(&[16 * MIB + 1])), expected);

    let rows = zlib(&vec![0; 16 * MIB + 1]);
    let dict = "/Type /XRef /Size 1 /W [1 1 1] /Filter /FlateDecode";
    assert_eq!(error(&with_section(dict, &rows)), expected);
}

#[test]
fn the_decompressed_size_of_all_streams_has_a_limit() {
    let expected = PdfError::Limit("the decompressed size of all streams");
    let opens = [15 * MIB, 16 * MIB, 16 * MIB, 16 * MIB, MIB];
    assert!(Document::open(&inflating_to(&opens)).is_ok());
    let exceeds = [15 * MIB, 16 * MIB, 16 * MIB, 16 * MIB, MIB + 1];
    assert_eq!(error(&inflating_to(&exceeds)), expected);
}

/// A PDF whose only section is a cross-reference stream.
fn with_section(dict: &str, data: &[u8]) -> Vec<u8> {
    let pdf = PdfBuilder::new("1.7");
    let at = pdf.len();
    let pdf = pdf.stream(1, dict, data);
    pdf.raw(&format!("startxref\n{at}\n%%EOF\n")).build()
}

#[test]
fn entries_that_compress_well_are_not_read_without_limit() {
    let rows = zlib(&vec![0; 4 * MIB]);
    let dict = "/Type /XRef /Size 4194304 /W [1 0 0] /Filter /FlateDecode";
    let expected = PdfError::Limit("the bytes read from objects");
    assert_eq!(error(&with_section(dict, &rows)), expected);
}

#[test]
fn a_stream_shared_by_many_revisions_is_not_read_without_limit() {
    // Empty stored blocks, which take time and decompress to nothing.
    let mut blocks = [0, 0, 0, 0xff, 0xff].repeat(MIB / 5);
    blocks.extend([1, 0, 0, 0xff, 0xff]);
    let pdf = PdfBuilder::new("1.7").object(1, "<< /Type /Catalog >>");
    let shared = pdf.len();
    let dict = "/Type /XRef /Size 1 /W [1 1 1] /Index [] /Filter /FlateDecode";
    let mut pdf = pdf.stream(2, dict, &wrap(&blocks, b""));
    for revisions in [10, 60] {
        for _ in 0..revisions {
            pdf = pdf.table(&format!("/Root 1 0 R /XRefStm {shared}"));
        }
        if revisions == 10 {
            assert!(Document::open(&pdf.clone().build()).is_ok());
        }
    }
    let expected = PdfError::Limit("the bytes read from objects");
    assert_eq!(error(&pdf.build()), expected);
}

#[test]
fn an_object_of_a_stream_shared_by_many_fields_is_not_read_without_limit() {
    let kids: Vec<_> = (100..300).map(|n| format!("{n} 0 R")).collect();
    let parent = format!("<< /FT /Sig /Kids [{}] >>", kids.join(" "));
    let no_kids = format!("[{}]", " ".repeat(MIB));
    let mut pdf = PdfBuilder::new("1.7")
        .object(1, &format!("<< /Type /Catalog {FORM} >>"))
        .object(4, &parent)
        .pack(8, Coding::Flate, &[(5, &no_kids)]);
    for kid in 100..300 {
        pdf = pdf.object(kid, "<< /T (A) /Kids 5 0 R >>");
    }
    let bytes = pdf.xref_stream(Coding::Flate, "/Root 1 0 R").build();
    let expected = PdfError::Limit("the bytes read from objects");
    assert_eq!(error(&bytes), expected);
}

#[test]
fn what_fails_in_an_object_stream_is_not_read_without_limit() {
    let blanks = " ".repeat(MIB);
    let dict = "/Type /ObjStm /N 1 /First 4 /Filter /FlateDecode";
    let mut damaged = zlib(&vec![b' '; 15 * MIB]);
    *damaged.last_mut().unwrap() ^= 1;
    let packed = |object: &str| PdfBuilder::new("1.7").pack(6, Coding::Flate, &[(5, object)]);
    let stream = |dict: &str, data: &[u8]| {
        let pdf = PdfBuilder::new("1.7").stream(6, dict, data);
        pdf.packed(6, &[5])
    };
    let kids: Vec<_> = (100..300).map(|n| format!("{n} 0 R")).collect();
    let parent = format!("<< /FT /Sig /V << >> /Kids [{}] >>", kids.join(" "));
    for (name, pdf) in [
        ("object", packed(&format!("{blanks}!"))),
        ("after a number", packed(&format!("1 {blanks}"))),
        ("after two numbers", packed(&format!("1 2 {blanks}"))),
        ("dictionary", stream(&format!("{blanks}!"), b"")),
        ("too large", stream(dict, &zlib(&vec![b' '; 17 * MIB]))),
        ("checksum", stream(dict, &damaged)),
    ] {
        let mut pdf = pdf
            .object(1, &format!("<< /Type /Catalog {FORM} >>"))
            .object(4, &parent);
        for kid in 100..300 {
            pdf = pdf.object(kid, "<< /T (B) /Lock 5 0 R >>");
        }
        let bytes = pdf.xref_stream(Coding::Flate, "/Root 1 0 R").build();
        let expected = PdfError::Limit("the bytes read from objects");
        let opened = Document::open(&bytes).err();
        assert_eq!(opened, Some(Error::Pdf(expected)), "{name}");
    }
}

#[test]
fn object_streams_inside_object_streams_are_not_read_without_limit() {
    let nested = |streams: u32| {
        let kids: Vec<_> = (100..100 + streams).map(|n| format!("{n} 0 R")).collect();
        let catalog = format!(
            "<< /Type /Catalog /AcroForm << /Fields [{}] >> >>",
            kids.join(" ")
        );
        let add = |pdf: PdfBuilder, field: u32, length: usize| {
            let dict = format!("/Type /ObjStm /N 1 /First 6 /Length {length:09}");
            let content = format!("{field} 0 << /FT /Sig >>\n");
            let pdf = pdf.open_stream(field + 100, &dict, content.as_bytes());
            pdf.packed(field + 100, &[field])
        };
        let content = "100 0 << /FT /Sig >>\n".len();
        let empty = PdfBuilder::new("1.7");
        let each = add(empty.clone(), 100, 0).len() - empty.len();
        let mut pdf = empty.object(1, &catalog);
        for field in 100..100 + streams {
            let after = (99 + streams - field) as usize * each;
            pdf = add(pdf, field, content + after + 2 * MIB);
        }
        let pdf = pdf.raw(&" ".repeat(2 * MIB)).raw("endstream\nendobj\n");
        pdf.xref_stream(Coding::Flate, "/Root 1 0 R").build()
    };
    assert!(Document::open(&nested(20)).is_ok());
    let expected = PdfError::Limit("the bytes read from objects");
    assert_eq!(error(&nested(40)), expected);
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
    let mut samples = vec![pdf.build(), updated.build(), linearized.build()];
    for coding in Coding::ALL {
        samples.extend([streams(coding, false), streams(coding, true)]);
    }
    samples
}

/// Two revisions with every object in object streams; `hybrid` tells the kind of the second one.
fn streams(coding: Coding, hybrid: bool) -> Vec<u8> {
    let root = "/Root 1 0 R";
    let pdf = PdfBuilder::new("1.5")
        .pack(
            8,
            coding,
            &[
                (1, "<< /Type /Catalog /AcroForm 4 0 R >>"),
                (4, "<< /Fields [5 0 R 6 0 R] >>"),
                (5, "<< /FT /Sig /T (First) >>"),
                (6, "<< /FT /Sig /T (Second) >>"),
            ],
        )
        .xref_stream(coding, root)
        .pack(
            20,
            coding,
            &[
                (5, "<< /FT /Sig /T (First) /V 7 0 R >>"),
                (7, "<< /SubFilter /ETSI.RFC3161 /Contents <3000> >>"),
            ],
        );
    let pdf = if hybrid {
        pdf.hybrid(coding, root)
    } else {
        pdf.xref_stream(coding, root)
    };
    pdf.build()
}

#[test]
fn the_samples_open_before_they_are_changed() {
    for sample in samples() {
        let document = Document::open(&sample).unwrap();
        assert_ne!(document.signature_fields(), []);
    }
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
        "endstream",
        "/Filter /FlateDecode",
        "/Index [0 9]",
        "/XRefStm 9",
        "/Type /XRef",
        "/Type /ObjStm",
    ]);
    prop_oneof![
        any::<u8>().prop_map(Change::Set),
        text.prop_map(|text| Change::Insert(text.into())),
        (1..40usize).prop_map(Change::Remove),
        (1..200usize).prop_map(Change::Repeat),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(6_000))]

    #[test]
    fn a_mutated_pdf_never_panics(
        sample in prop::sample::select(samples()),
        changes in prop::collection::vec((any::<prop::sample::Index>(), change()), 1..6),
    ) {
        let mut bytes = sample;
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
