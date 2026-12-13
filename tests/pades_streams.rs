//! What `pades::Document` tells of PDFs with cross-reference and object streams.

mod common;

use common::pdf::PdfBuilder;
use common::pdf::streams::Coding;
use rades::pades::{CertificationLevel, Document, PdfVersion, SignatureField};

type Objects<'a> = &'a [(u32, &'a str)];

#[derive(Debug, Clone, Copy)]
enum Kind {
    Table,
    Stream,
    /// A cross-reference stream, with every object in an object stream.
    Packed,
    /// A hybrid, with every object but the catalog in an object stream.
    Hybrid,
}

const KINDS: [Kind; 4] = [Kind::Table, Kind::Stream, Kind::Packed, Kind::Hybrid];

const ROOT: &str = "/Root 1 0 R";

/// `pdf` with one more revision; `container` is the number of its object stream, if it has one.
fn revision(
    mut pdf: PdfBuilder,
    kind: Kind,
    coding: Coding,
    container: u32,
    objects: Objects<'_>,
) -> PdfBuilder {
    let (plain, packed): (Vec<_>, Vec<_>) = objects.iter().partition(|(number, _)| match kind {
        Kind::Table | Kind::Stream => true,
        Kind::Packed => false,
        Kind::Hybrid => *number == 1,
    });
    for (number, body) in plain {
        pdf = pdf.object(number, body);
    }
    if !packed.is_empty() {
        pdf = pdf.pack(container, coding, &packed);
    }
    match kind {
        Kind::Table => pdf.table(ROOT),
        Kind::Stream | Kind::Packed => pdf.xref_stream(coding, ROOT),
        Kind::Hybrid => pdf.hybrid(coding, ROOT),
    }
}

#[derive(Debug, PartialEq)]
struct Facts {
    version: PdfVersion,
    fields: Vec<SignatureField>,
    certification: Option<CertificationLevel>,
    xfa: bool,
    validation_data: bool,
}

fn facts(bytes: &[u8]) -> Facts {
    let document = Document::open(bytes).unwrap();
    Facts {
        version: document.version(),
        fields: document.signature_fields().to_vec(),
        certification: document.certification(),
        xfa: document.has_xfa(),
        validation_data: document.has_validation_data(),
    }
}

const SIGNATURE: &str =
    "<< /Type /Sig /SubFilter /ETSI.CAdES.detached /ByteRange [0 20 30 10] /Contents <0012> >>";

#[test]
fn every_kind_of_section_gives_the_same_facts() {
    let documents: [Objects<'_>; 5] = [
        &[(1, "<< /Type /Catalog /Version /2.0 >>")],
        &[
            (1, "<< /Type /Catalog /AcroForm 4 0 R >>"),
            (4, "<< /Fields [5 0 R 7 0 R] >>"),
            (5, "<< /FT /Sig /T (First) /V 6 0 R >>"),
            (6, SIGNATURE),
            (7, "<< /FT /Sig /T (Second) >>"),
        ],
        &[
            (1, "<< /Type /Catalog /AcroForm << /Fields 4 0 R >> >>"),
            (4, "[5 0 R]"),
            (5, "<< /T 6 0 R /Kids [7 0 R] >>"),
            (6, "(Parties)"),
            (7, "<< /T (Buyer) /FT /Sig /Parent 5 0 R >>"),
        ],
        &[
            (1, "<< /Type /Catalog /AcroForm 4 0 R >>"),
            (4, "<< /SigFlags 3 >>"),
        ],
        &[
            (
                1,
                "<< /Type /Catalog /AcroForm 4 0 R /Perms << /DocMDP 5 0 R >> /DSS 7 0 R >>",
            ),
            (4, "<< /XFA [] >>"),
            (5, "<< /Reference [6 0 R] >>"),
            (
                6,
                "<< /TransformMethod /DocMDP /TransformParams << /P 3 >> >>",
            ),
            (7, "<< >>"),
        ],
    ];
    for objects in documents {
        let build = |kind, coding| {
            let pdf = PdfBuilder::new("1.7");
            revision(pdf, kind, coding, 8, objects).build()
        };
        let classic = facts(&build(Kind::Table, Coding::Plain));
        for kind in KINDS {
            for coding in Coding::ALL {
                let modern = facts(&build(kind, coding));
                assert_eq!(modern, classic, "{kind:?} {coding:?}");
            }
        }
    }
}

#[test]
fn revisions_of_any_kind_follow_one_another() {
    let revisions: [(u32, Objects<'_>); 3] = [
        (
            20,
            &[
                (1, "<< /Type /Catalog /AcroForm 4 0 R >>"),
                (4, "<< /Fields [5 0 R 7 0 R] >>"),
                (5, "<< /FT /Sig /T (First) >>"),
                (7, "<< /FT /Sig /T (Kept) >>"),
            ],
        ),
        (
            30,
            &[(5, "<< /FT /Sig /T (First) /V 6 0 R >>"), (6, SIGNATURE)],
        ),
        (
            40,
            &[
                (4, "<< /Fields [7 0 R 5 0 R 8 0 R] >>"),
                (8, "<< /FT /Sig /T (Last) >>"),
            ],
        ),
    ];
    let build = |kinds: [Kind; 3]| {
        let mut pdf = PdfBuilder::new("1.7");
        for (kind, (container, objects)) in kinds.into_iter().zip(revisions) {
            pdf = revision(pdf, kind, Coding::Png, container, objects);
        }
        pdf.build()
    };
    let classic = facts(&build([Kind::Table; 3]));
    let names: Vec<_> = classic.fields.iter().map(SignatureField::name).collect();
    assert_eq!(names, ["Kept", "First", "Last"]);
    for first in KINDS {
        for second in KINDS {
            for third in KINDS {
                let kinds = [first, second, third];
                assert_eq!(facts(&build(kinds)), classic, "{kinds:?}");
            }
        }
    }
}

const ONE_FIELD: (u32, &str) = (1, "<< /Type /Catalog /AcroForm << /Fields [5 0 R] >> >>");

fn names(pdf: PdfBuilder) -> Vec<String> {
    let facts = facts(&pdf.build());
    facts
        .fields
        .iter()
        .map(|field| field.name().to_owned())
        .collect()
}

#[test]
fn the_table_of_a_hybrid_goes_before_its_stream() {
    let pdf = PdfBuilder::new("1.7")
        .object(ONE_FIELD.0, ONE_FIELD.1)
        .object(5, "<< /FT /Sig /T (Table) >>")
        .pack(8, Coding::Flate, &[(5, "<< /FT /Sig /T (Stream) >>")])
        .hybrid(Coding::Flate, ROOT);
    assert_eq!(names(pdf), ["Table"]);
}

#[test]
fn an_object_freed_by_a_later_cross_reference_stream_is_gone() {
    let pdf = PdfBuilder::new("1.7")
        .pack(8, Coding::Flate, &[ONE_FIELD, (5, "<< /FT /Sig >>")])
        .xref_stream(Coding::Flate, ROOT);
    assert_eq!(names(pdf.clone()), [""]);
    for row in [[0, 0, 0], [9, 5, 5]] {
        let previous = pdf.section();
        let dict = format!("/Type /XRef /Size 11 /W [1 1 1] /Index [5 1] {ROOT} /Prev {previous}");
        let at = pdf.len();
        let newer = pdf.clone().stream(10, &dict, &row);
        let newer = newer.raw(&format!("startxref\n{at}\n%%EOF\n"));
        assert_eq!(names(newer), [""; 0], "{row:?}");
    }
}

#[test]
fn an_object_in_a_stream_has_generation_0() {
    let pdf = PdfBuilder::new("1.7")
        .object(1, "<< /Type /Catalog /AcroForm << /Fields [5 1 R] >> >>")
        .pack(8, Coding::Flate, &[(5, "<< /FT /Sig >>")])
        .xref_stream(Coding::Flate, ROOT);
    assert_eq!(names(pdf), [""; 0]);
}

#[test]
fn the_defaults_of_a_cross_reference_stream_apply() {
    let pdf = PdfBuilder::new("1.7")
        .object(1, "<< /Type /Catalog /AcroForm 2 0 R >>")
        .object(2, "<< /Fields [3 0 R] >>")
        .object(3, "<< /FT /Sig /T (First) >>");
    let bytes = pdf.clone().build();
    let at = pdf.len();
    // Every entry is of type 1 and generation 0, and they start at object 0.
    let mut rows = vec![0, 0];
    for object in ["1 0 obj", "2 0 obj", "3 0 obj"] {
        let offset = bytes.windows(7).position(|w| w == object.as_bytes());
        rows.extend(u16::try_from(offset.unwrap()).unwrap().to_be_bytes());
    }
    let dict = format!("/Type /XRef /Size 4 /W [0 2 0] {ROOT}");
    let pdf = pdf.stream(4, &dict, &rows);
    assert_eq!(
        names(pdf.raw(&format!("startxref\n{at}\n%%EOF"))),
        ["First"]
    );
}

#[test]
fn the_entries_of_an_object_stream_may_be_references() {
    let field = "5 0 << /FT /Sig /T (First) >>";
    let pdf = PdfBuilder::new("1.7")
        .object(ONE_FIELD.0, ONE_FIELD.1)
        .object(2, &field.len().to_string())
        .object(3, "1")
        .object(4, "4");
    let dict = "/Type /ObjStm /Length 2 0 R /N 3 0 R /First 4 0 R";
    let pdf = pdf.open_stream(8, dict, field.as_bytes());
    let pdf = pdf.raw("\nendstream\nendobj\n").packed(8, &[5]);
    assert_eq!(names(pdf.xref_stream(Coding::Flate, ROOT)), ["First"]);
}

#[test]
fn a_linearized_file_with_cross_reference_streams_opens() {
    let objects = [
        (1, "<< /Type /Catalog /AcroForm 4 0 R >>"),
        (4, "<< /Fields [5 0 R] >>"),
    ];
    let row = |kind: u8, offset: usize| {
        let [high, low] = u16::try_from(offset).unwrap().to_be_bytes();
        [kind, high, low, 0]
    };
    let front = |main: usize, rows: &[u8]| {
        let start = PdfBuilder::new("1.7");
        let first = start.len();
        let dict = format!("/Type /XRef /Size 10 /W [1 2 1] /Index [1 1 8 1] /Prev {main:06}");
        let start = start.stream(9, &format!("{dict} {ROOT}"), rows);
        start.raw(&format!("startxref\n0\n%%EOF\n% {first:06}\n"))
    };
    let body = |start: PdfBuilder| {
        let field = [(5, "<< /FT /Sig /T (First) >>")];
        let catalog = start.len();
        let pdf = start.object(1, objects[0].1);
        let container = pdf.len();
        let pdf = pdf.pack(8, Coding::Flate, &[objects[1], field[0]]);
        (catalog, container, pdf)
    };
    let (catalog, container, pdf) = body(front(0, &[0; 8]));
    let rows = [row(1, catalog), row(1, container)].concat();
    let (_, _, pdf) = body(front(pdf.len(), &rows));
    let first = PdfBuilder::new("1.7").len();
    let dict = "/Type /XRef /Size 6 /W [1 1 1] /Index [4 2]";
    let pdf = pdf.stream(10, dict, &[2, 8, 0, 2, 8, 1]);
    assert_eq!(
        names(pdf.raw(&format!("startxref\n{first}\n%%EOF\n"))),
        ["First"]
    );
}
