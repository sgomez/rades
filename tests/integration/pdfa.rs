//! PDF/A files made here, before and after a signature, invisible or with a stamp;
//! `tests/pdfa/manifest.tsv` has what veraPDF says of each, which `just oracles` checks.

use crate::common;

use common::pades::sign;
use common::pdf::PdfBuilder;
use common::{assert_golden, read};
use rades::pades::{Document, Options, Place, Rect, Stamp};

const ID: &str = "/ID [<00112233445566778899aabbccddeeff> <00112233445566778899aabbccddeeff>]";

const FIELD_PAGE: &str = "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Resources << >> \
                          /Annots [5 0 R] >>";
const FIELD: &str = "<< /Type /Annot /Subtype /Widget /FT /Sig /T (Sign) /F 132 /Rect [0 0 0 0] \
                     /P 3 0 R /AP << /N 6 0 R >> >>";
const EMPTY_FORM: &str =
    "<< /Type /XObject /Subtype /Form /BBox [0 0 0 0] /Length 0 >>\nstream\n\nendstream";

/// One page with no text, colour or fonts, so that nothing but the structure is judged; `field`
/// puts in it an empty signature field that has an appearance.
fn pdfa(version: &str, identification: &str, field: bool) -> Vec<u8> {
    let xmp = format!(
        "<?xpacket begin=\"\u{feff}\" id=\"W5M0MpCehiHzreSzNTczkc9d\"?>\n\
         <x:xmpmeta xmlns:x=\"adobe:ns:meta/\">\
         <rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\">\
         <rdf:Description rdf:about=\"\" xmlns:pdfaid=\"http://www.aiim.org/pdfa/ns/id/\">\
         {identification}</rdf:Description></rdf:RDF></x:xmpmeta>\n<?xpacket end=\"w\"?>"
    );
    let form = if field {
        " /AcroForm << /Fields [5 0 R] >>"
    } else {
        ""
    };
    let page = if field {
        FIELD_PAGE
    } else {
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Resources << >> >>"
    };
    let mut pdf = PdfBuilder::new(version)
        .object(
            1,
            &format!("<< /Type /Catalog /Pages 2 0 R /Metadata 4 0 R{form} >>"),
        )
        .object(2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>")
        .object(3, page)
        .object(
            4,
            &format!(
                "<< /Type /Metadata /Subtype /XML /Length {} >>\nstream\n{xmp}\nendstream",
                xmp.len()
            ),
        );
    if field {
        pdf = pdf.object(5, FIELD).object(6, EMPTY_FORM);
    }
    pdf.table(&format!("/Root 1 0 R {ID}")).build()
}

fn part(number: &str, conformance: &str) -> String {
    let letter = if conformance.is_empty() {
        "<pdfaid:rev>2020</pdfaid:rev>".to_owned()
    } else {
        format!("<pdfaid:conformance>{conformance}</pdfaid:conformance>")
    };
    format!("<pdfaid:part>{number}</pdfaid:part>{letter}")
}

/// Each part of the standard, and whether the file has a field to sign.
const CASES: [(&str, &str, &str, bool); 5] = [
    ("pdfa-1b", "1.4", "1", false),
    ("pdfa-1b-field", "1.4", "1", true),
    ("pdfa-2b", "1.7", "2", false),
    ("pdfa-3b", "1.7", "3", false),
    ("pdfa-4", "2.0", "4", false),
];

#[test]
fn an_invisible_signature_goes_after_each_part_of_pdfa() {
    for (name, version, number, field) in CASES {
        let conformance = if number == "4" { "" } else { "B" };
        let file = pdfa(version, &part(number, conformance), field);
        assert_golden(&format!("pdfa/{name}.pdf"), &file);
        let options = if field {
            Options::default().field("Sign")
        } else {
            Options::default()
        };
        let signed = sign(&file, &options);
        assert!(signed.starts_with(&file), "{name}");
        assert_golden(&format!("pdfa/{name}-signed.pdf"), &signed);
        let document = Document::open(&signed).unwrap();
        assert_eq!(document.signature_fields().len(), 1, "{name}");
    }
}

/// What each part of the standard makes of the stamps: text, and only a rubric in gray or colour.
#[test]
fn a_stamp_goes_after_each_part_of_pdfa() {
    let stamps: [(&str, Stamp); 3] = [
        ("text", Stamp::new([place()]).text("Signed by a test")),
        (
            "rubric-gray",
            Stamp::new([place()]).rubric(read("jpeg/gray.jpg")),
        ),
        (
            "rubric-colour",
            Stamp::new([place()]).rubric(read("jpeg/rgb.jpg")),
        ),
    ];
    for (name, version, number, field) in CASES {
        if field {
            continue;
        }
        let conformance = if number == "4" { "" } else { "B" };
        let file = pdfa(version, &part(number, conformance), false);
        for (kind, stamp) in &stamps {
            let signed = sign(&file, &Options::default().stamp(stamp.clone()));
            assert!(signed.starts_with(&file), "{name} {kind}");
            assert_golden(&format!("pdfa/{name}-{kind}-signed.pdf"), &signed);
            let document = Document::open(&signed).unwrap();
            assert_eq!(document.pdfa().unwrap().unwrap().part().to_string(), number);
        }
    }
}

fn place() -> Place {
    Place::new(0, Rect::new(20.0, 20.0, 180.0, 80.0))
}

#[test]
fn metadata_that_cannot_be_read_does_not_stop_the_signature() {
    let file = pdfa("1.7", &part("2", "B"), false);
    let broken = common::replace(&file, b"/Type /Metadata", b"/Filter /ABCDEF");
    let document = Document::open(&broken).unwrap();
    assert!(document.pdfa().is_err());
    let signed = sign(&broken, &Options::default());
    assert!(signed.starts_with(&broken));
}
