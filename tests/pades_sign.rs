//! PAdES B-B in a new invisible field, through the two-phase API.

mod common;

use common::pades::{RSA_SHA256, pending, sign};
use common::pdf::streams::Coding;
use common::pdf::{PdfBuilder, one_page, replace};
use rades::Error;
use rades::pades::{Document, Options, PdfError, SignatureKind};

fn field_names(pdf: &[u8]) -> Vec<String> {
    let document = Document::open(pdf).unwrap();
    let fields = document.signature_fields().iter();
    fields.map(|field| field.name().to_owned()).collect()
}

#[test]
fn a_signature_goes_in_a_new_field_of_a_new_revision() {
    let pdf = one_page("", &[]).build();

    let signed = sign(&pdf, &Options::default());

    assert!(signed.starts_with(&pdf));
    let document = Document::open(&signed).unwrap();
    let [field] = document.signature_fields() else {
        panic!("one field expected");
    };
    assert_eq!(field.name(), "Signature1");
    let signature = field.signature().unwrap();
    assert_eq!(signature.kind(), SignatureKind::Signature);
    assert_eq!(signature.sub_filter(), Some("ETSI.CAdES.detached"));
}

/// A one-page PDF with these entries in its catalog and its page, and what they refer to.
fn pdf_with(catalog: &str, page: &str) -> Vec<u8> {
    let page = format!("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] {page} >>");
    let catalog = format!("<< /Type /Catalog /Pages 2 0 R {catalog} >>");
    let objects = [
        catalog.as_str(),
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        &page,
        "<< /Fields [5 0 R] /DA (/Helv 0 Tf) /SigFlags 1 >>",
        "<< /FT /Sig /T (Empty) >>",
        "[5 0 R]",
        "[8 0 R]",
        "<< /Type /Annot /Subtype /Link /Rect [0 0 9 9.50] >>",
        "<< /Fields 6 0 R /DA (/Helv 0 Tf) >>",
    ];
    let numbered = (1..).zip(objects);
    let pdf = numbered.fold(PdfBuilder::new("1.7"), |pdf, (number, object)| {
        pdf.object(number, object)
    });
    pdf.table("/Root 1 0 R").build()
}

/// The newest body of an object of `pdf`.
fn object(pdf: &[u8], number: u32) -> String {
    let text = String::from_utf8_lossy(pdf);
    let start = format!("\n{number} 0 obj\n");
    let at = text.rfind(&start).unwrap() + start.len();
    text[at..][..text[at..].find("\nendobj").unwrap()].to_owned()
}

#[test]
fn the_form_may_be_missing_direct_or_referenced() {
    for (catalog, changed, body, names) in [
        (
            "",
            1,
            "<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [11 0 R] /SigFlags 3 >> /Extensions << /ADBE << /BaseVersion /1.7 /ExtensionLevel 8 >> >> >>",
            &["Signature1"][..],
        ),
        (
            "/AcroForm null",
            1,
            "<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [11 0 R] /SigFlags 3 >> /Extensions << /ADBE << /BaseVersion /1.7 /ExtensionLevel 8 >> >> >>",
            &["Signature1"],
        ),
        (
            "/AcroForm << /X true >>",
            1,
            "<< /Type /Catalog /Pages 2 0 R /AcroForm << /X true /Fields [11 0 R] /SigFlags 3 >> /Extensions << /ADBE << /BaseVersion /1.7 /ExtensionLevel 8 >> >> >>",
            &["Signature1"],
        ),
        (
            "/AcroForm << /Fields [5 0 R] /SigFlags 1 >>",
            1,
            "<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [5 0 R 11 0 R] /SigFlags 3 >> /Extensions << /ADBE << /BaseVersion /1.7 /ExtensionLevel 8 >> >> >>",
            &["Empty", "Signature1"],
        ),
        (
            "/AcroForm 4 0 R",
            4,
            "<< /DA (/Helv 0 Tf) /Fields [5 0 R 11 0 R] /SigFlags 3 >>",
            &["Empty", "Signature1"],
        ),
        (
            "/AcroForm 9 0 R",
            9,
            "<< /Fields 6 0 R /DA (/Helv 0 Tf) /SigFlags 3 >>",
            &["Empty", "Signature1"],
        ),
        (
            "/AcroForm 9 0 R",
            6,
            "[5 0 R 11 0 R]",
            &["Empty", "Signature1"],
        ),
    ] {
        let signed = sign(&pdf_with(catalog, ""), &Options::default());
        assert_eq!(field_names(&signed), names, "{catalog}");
        assert_eq!(object(&signed, changed), body, "{catalog}");
    }
}

#[test]
fn the_annotations_of_the_page_may_be_missing_direct_or_referenced() {
    const PAGE: &str = "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200]";
    for (annotations, changed, body) in [
        ("", 3, format!("{PAGE} /Annots [11 0 R] >>")),
        ("/Annots null", 3, format!("{PAGE} /Annots [11 0 R] >>")),
        ("/Annots 99 0 R", 3, format!("{PAGE} /Annots [11 0 R] >>")),
        (
            "/Annots [8 0 R]",
            3,
            format!("{PAGE} /Annots [8 0 R 11 0 R] >>"),
        ),
        ("/Annots 7 0 R", 7, "[8 0 R 11 0 R]".to_owned()),
    ] {
        let signed = sign(&pdf_with("", annotations), &Options::default());
        assert_eq!(object(&signed, changed), body, "{annotations}");
    }
}

#[test]
fn an_array_shared_by_the_form_and_the_page_gets_the_field_once() {
    let pdf = pdf_with("/AcroForm 9 0 R", "/Annots 6 0 R");
    let signed = sign(&pdf, &Options::default());
    assert_eq!(object(&signed, 6), "[5 0 R 11 0 R]");
}

#[test]
fn the_field_is_invisible_and_on_the_first_page() {
    let signed = sign(&pdf_with("", ""), &Options::default());
    let field = "<< /Type /Annot /Subtype /Widget /FT /Sig /T (Signature1) /F 132 \
                 /Rect [0 0 0 0] /P 3 0 R /V 10 0 R >>";
    assert_eq!(object(&signed, 11), field);
}

fn refusal(pdf: &[u8], options: &Options) -> Error {
    match pending(pdf, "signer-rsa", RSA_SHA256, options) {
        Err(error) => error,
        Ok(_) => panic!("the pdf was signed"),
    }
}

/// A PDF whose form has a signature field, a text field and a field with two children.
fn pdf_with_names(first: &str, second: &str) -> Vec<u8> {
    one_page(
        "/AcroForm << /Fields [4 0 R 5 0 R 6 0 R] >>",
        &[
            (4, &format!("<< /FT /Sig /T {first} >>")),
            (5, &format!("<< /FT /Tx /T {second} >>")),
            (6, "<< /T (Parties) /Kids [7 0 R 8 0 R] >>"),
            (7, "<< /FT /Tx /T (Buyer) /Parent 6 0 R >>"),
            (8, "<< /FT /Sig /T (Seller) /Parent 6 0 R >>"),
        ],
    )
    .build()
}

#[test]
fn the_field_takes_the_name_given_or_the_first_free_one() {
    for (first, second, given, name) in [
        ("(A)", "(B)", None, "Signature1"),
        ("(Signature1)", "(B)", None, "Signature2"),
        ("(Signature2)", "(Signature1)", None, "Signature3"),
        ("(Signature2)", "(B)", None, "Signature1"),
        ("(A)", "(B)", Some("Approval"), "Approval"),
        ("(A)", "(B)", Some("Buyer"), "Buyer"),
        ("(A)", "(B)", Some("Firma (1\\2)"), "Firma (1\\2)"),
        ("(A)", "(B)", Some("Año 1 Ω 😀"), "Año 1 Ω 😀"),
    ] {
        let mut options = Options::default();
        if let Some(given) = given {
            options = options.new_field(given);
        }
        let signed = sign(&pdf_with_names(first, second), &options);
        assert_eq!(field_names(&signed).last().unwrap(), name);
    }
}

#[test]
fn a_name_in_use_is_refused() {
    for (first, second, name) in [
        ("(First)", "(B)", "First"),
        ("<FEFF00460069007200730074>", "(B)", "First"),
        ("(A)", "(Notes)", "Notes"),
        ("(A)", "(B)", "Parties"),
    ] {
        let options = Options::default().new_field(name);
        let error = refusal(&pdf_with_names(first, second), &options);
        assert_eq!(error, PdfError::FieldNameInUse(name.to_owned()).into());
    }
}

#[test]
fn a_name_that_cannot_be_a_partial_one_is_refused() {
    for name in ["", "Parties.Buyer"] {
        let error = refusal(&pdf_with("", ""), &Options::default().new_field(name));
        assert_eq!(error, PdfError::InvalidFieldName(name.to_owned()).into());
    }
}

/// The object number of the page that gets the field.
fn page_signed(pages: &[(u32, &str)]) -> Result<String, Error> {
    let mut pdf = PdfBuilder::new("1.7").object(1, "<< /Type /Catalog /Pages 2 0 R >>");
    for (number, body) in pages {
        pdf = pdf.object(*number, body);
    }
    let pdf = pdf.table("/Root 1 0 R /Size 20").build();
    let pdf = replace(&pdf, &format!("/Size {} ", pages.last().unwrap().0 + 1), "");
    pending(&pdf, "signer-rsa", RSA_SHA256, &Options::default())?;
    let field = object(&sign(&pdf, &Options::default()), 21);
    let page = field.split_once("/P ").unwrap().1;
    Ok(page.split_once(" 0 R").unwrap().0.to_owned())
}

#[test]
fn the_first_page_is_found_in_the_page_tree() {
    const PAGE: &str = "<< /Type /Page >>";
    for (pages, expected) in [
        (
            &[
                (2, "<< /Type /Pages /Kids [4 0 R 3 0 R] >>"),
                (3, PAGE),
                (4, PAGE),
            ][..],
            "4",
        ),
        (
            &[(2, "<< /Kids 4 0 R >>"), (3, "<< >>"), (4, "[3 0 R]")],
            "3",
        ),
        (
            &[
                (2, "<< /Type /Pages /Kids [null 3 0 R 4 0 R 5 0 R] >>"),
                (3, "<< /Type /Pages /Kids [] >>"),
                (4, "<< /Type /Pages /Kids [6 0 R] >>"),
                (5, PAGE),
                (6, "7 0 R"),
                (7, PAGE),
            ],
            "7",
        ),
        (&[(2, PAGE)], "2"),
    ] {
        assert_eq!(page_signed(pages).unwrap(), expected, "{pages:?}");
    }
}

#[test]
fn a_damaged_page_tree_is_refused() {
    for (pages, expected) in [
        (&[(2, "null")][..], PdfError::MissingEntry("page")),
        (
            &[(2, "<< /Type /Pages /Kids [] >>")],
            PdfError::MissingEntry("page"),
        ),
        (
            &[(2, "<< /Type /Pages /Kids [2 0 R] >>")],
            PdfError::ReferenceLoop { object: 2 },
        ),
        (
            &[(2, "<< /Type /Pages /Kids [<< >>] >>")],
            PdfError::InvalidEntry("/Kids"),
        ),
        (
            &[(2, "<< /Type /Pages /Kids 5 >>")],
            PdfError::InvalidEntry("/Kids"),
        ),
        (
            &[(2, "<< /Type /Pages /Kids [1] >>")],
            PdfError::InvalidEntry("/Kids"),
        ),
        (
            &[(2, "<< /Type /Pages >>")],
            PdfError::InvalidEntry("/Type"),
        ),
        (
            &[(2, "<< /Type /Page /Kids [] >>")],
            PdfError::InvalidEntry("/Type"),
        ),
        (
            &[(2, "<< /Type /Page /Annots 5 >>")],
            PdfError::InvalidEntry("/Annots"),
        ),
    ] {
        assert_eq!(page_signed(pages), Err(expected.into()), "{pages:?}");
    }
    let pdf = PdfBuilder::new("1.7")
        .object(1, "<< /Type /Catalog >>")
        .table("/Root 1 0 R");
    let error = refusal(&pdf.build(), &Options::default());
    assert_eq!(error, PdfError::MissingEntry("/Pages").into());
}

/// The trailer and what follows it.
fn ending(pdf: &[u8]) -> String {
    let text = String::from_utf8_lossy(pdf);
    text[text.rfind("trailer").unwrap()..].to_owned()
}

#[test]
fn the_revision_ends_in_a_table_of_its_objects() {
    let pdf = one_page("", &[]);
    let pdf = pdf.table("/Info 2 0 R /Root 1 0 R");
    let previous = pdf.section();
    let bytes = pdf.build();
    let signed = sign(&bytes, &Options::default());

    let offset = |text: &str| bytes.len() + find(&signed[bytes.len()..], text.as_bytes());
    let section = offset("xref\n");
    let entries = [
        format!("1 1\n{:010} 00000 n \n", offset("1 0 obj")),
        format!("3 3\n{:010} 00000 n \n", offset("3 0 obj")),
        format!("{:010} 00000 n \n", offset("4 0 obj")),
        format!("{:010} 00000 n \n", offset("5 0 obj")),
    ];
    let table = String::from_utf8_lossy(&signed[section..]).into_owned();
    let expected = format!(
        "xref\n{}trailer\n<< /Info 2 0 R /Root 1 0 R /Size 6 /Prev {previous} >>\n\
         startxref\n{section}\n%%EOF\n",
        entries.concat()
    );
    assert_eq!(table, expected);
}

#[test]
fn the_second_half_of_the_id_follows_the_content() {
    let with_id = |id: &str, media: &str| {
        let page = one_page("", &[(4, media)]);
        let pdf = page
            .object(5, "(first)")
            .table(&format!("/Root 1 0 R {id}"));
        ending(&sign(&pdf.build(), &Options::default()))
    };
    let id = |ending: &str| {
        let id = ending.split_once("/ID [").unwrap().1;
        let id = id.split_once(']').unwrap().0.to_owned();
        let (first, second) = id.rsplit_once(' ').unwrap();
        (first.to_owned(), second.to_owned())
    };
    let (first, second) = id(&with_id("/ID [(first) (second)]", "1"));
    assert_eq!(first, "(first)");
    assert_eq!(second.len(), 34, "{second}");
    assert_ne!(id(&with_id("/ID [(first) (second)]", "2")).1, second);
    let referenced = id(&with_id("/ID [5 0 R (second)]", "1"));
    assert_eq!(referenced.0, "5 0 R");
    assert!(!with_id("", "1").contains("/ID"));
}

#[test]
fn a_revision_starts_on_a_line_of_its_own() {
    let pdf = one_page("", &[]).build();
    let pdf = pdf.strip_suffix(b"\n").unwrap();
    let signed = sign(pdf, &Options::default());
    assert!(signed.starts_with(pdf));
    assert!(signed[pdf.len()..].starts_with(b"\n1 0 obj\n"));
}

#[test]
fn objects_keep_their_generation_and_numbers_in_use_are_not_taken() {
    let pdf = PdfBuilder::new("1.7")
        .object(1, "<< /Type /Catalog /Pages 2 0 R >>")
        .object(2, "<< /Type /Pages /Kids [3 7 R] >>");
    let page = pdf.len();
    let table = page + "3 7 obj\n<< /Type /Page >>\nendobj\n".len();
    let catalog = find(&pdf.clone().build(), b"1 0 obj");
    let pages = find(&pdf.clone().build(), b"2 0 obj");
    let pdf = pdf.raw(&format!(
        "3 7 obj\n<< /Type /Page >>\nendobj\nxref\n1 3\n{catalog:010} 00000 n \n\
         {pages:010} 00000 n \n{page:010} 00007 n \n8 1\n0000000000 00001 f \n\
         trailer\n<< /Size 4 /Root 1 0 R >>\nstartxref\n{table}\n%%EOF\n"
    ));
    let signed = sign(&pdf.build(), &Options::default());
    let text = String::from_utf8_lossy(&signed).into_owned();
    assert!(text.contains("\n3 7 obj\n<< /Type /Page /Annots [10 0 R] >>\nendobj\n"));
    assert!(text.contains(" 00007 n \n9 2\n"), "{text}");
    assert!(text.contains("/Size 11 "));
}

fn find(bytes: &[u8], text: &[u8]) -> usize {
    let mut windows = bytes.windows(text.len());
    windows.position(|w| w == text).unwrap()
}

#[test]
fn what_the_revision_rewrites_keeps_its_values() {
    let values = "[true false null 1 -2 +3 1.50 -.5 99999999999999999999 4 0 R (a\\(\\)\\\\b) \
                  (\\n\\377) <61> /A#20#23#2fB [] << /K /V >>]";
    let written = "[true false null 1 -2 3 1.50 -.5 99999999999999999999 4 0 R (a\\(\\)\\\\b) \
                   <0aff> (a) /A#20#23#2fB [] << /K /V >>]";
    let signed = sign(&pdf_with(&format!("/X {values}"), ""), &Options::default());
    let catalog = object(&signed, 1);
    assert!(catalog.contains(&format!(" /X {written} ")), "{catalog}");
}

#[test]
fn an_id_that_is_not_a_pair_is_refused() {
    let pdf = one_page("", &[]).table("/Root 1 0 R /ID [(one)]").build();
    let error = refusal(&pdf, &Options::default());
    assert_eq!(error, PdfError::InvalidEntry("/ID").into());
}

#[test]
fn a_trailer_that_cannot_get_a_revision_is_refused() {
    let full = one_page("", &[]).build();
    let full = replace(&full, "/Size 4", "/Size 8388607");
    let error = refusal(&full, &Options::default());
    assert_eq!(error, PdfError::Limit("the number of objects").into());

    let direct = one_page("", &[]).build();
    let root = "/Root << /Type /Catalog /Pages 2 0 R >>";
    let direct = replace(&direct, "/Root 1 0 R", root);
    let error = refusal(&direct, &Options::default());
    assert_eq!(error, PdfError::InvalidEntry("/Root").into());
}

#[test]
fn the_errors_of_a_field_name_tell_it() {
    for (error, text) in [
        (
            PdfError::FieldNameInUse("First".into()),
            "form already has a field named \"First\"",
        ),
        (
            PdfError::InvalidFieldName("A.B".into()),
            "\"A.B\" cannot name a new field",
        ),
    ] {
        assert_eq!(error.to_string(), text);
    }
}

#[test]
fn a_pdf_with_cross_reference_streams_is_not_signed_yet() {
    let objects = [
        (1, "<< /Type /Catalog /Pages 2 0 R >>"),
        (2, "<< /Type /Page >>"),
    ];
    let packed = PdfBuilder::new("1.5").pack(3, Coding::Plain, &objects);
    let root = "/Root 1 0 R";
    let table = PdfBuilder::new("1.5")
        .object(1, objects[0].1)
        .object(2, objects[1].1)
        .table(root);
    for pdf in [
        packed.clone().xref_stream(Coding::Plain, root),
        packed.hybrid(Coding::Plain, root),
        table.object(4, "null").xref_stream(Coding::Plain, root),
    ] {
        let error = refusal(&pdf.build(), &Options::default());
        assert_eq!(error, PdfError::UnsignableXrefStream.into());
    }
}
