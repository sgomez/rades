//! Signing a field that is already in the PDF.

use crate::common;

use common::assert_golden;
use common::pades::{RSA_SHA256, pending, sign};
use common::pdf::{PdfBuilder, replace};
use rades::Error;
use rades::pades::{CertificationLevel, Document, Options, PdfError};

/// The form of a PDF with one page and these field objects, which start at number 4 and of which
/// the first is the only one in `/Fields`.
fn with_fields(form: &str, objects: &[&str]) -> Vec<u8> {
    let objects = (4..).zip(objects.iter().copied());
    let pdf = objects.fold(
        PdfBuilder::new("1.7")
            .object(
                1,
                &format!("<< /Type /Catalog /Pages 2 0 R /AcroForm {form} >>"),
            )
            .object(2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>")
            .object(
                3,
                "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Resources << >> \
                 /Annots [4 0 R] >>",
            ),
        |pdf, (number, object)| pdf.object(number, object),
    );
    pdf.table("/Root 1 0 R").build()
}

const NESTED_FIELD: &str = "<< /Type /Annot /Subtype /Widget /FT /Sig /T (Sign) /F 4 \
                            /Parent 4 0 R /Rect [0 0 0 0] /P 3 0 R >>";
const WIDGET: &str = "<< /Type /Annot /Subtype /Widget /F 4 /Parent 4 0 R \
                      /Rect [10 20 110 70] /P 3 0 R >>";

const EMPTY: &str = "<< /Type /Annot /Subtype /Widget /FT /Sig /T (Sign) /F 4 \
                     /Rect [10 20 110 70] /P 3 0 R >>";

fn simple() -> Vec<u8> {
    with_fields("<< /Fields [4 0 R] >>", &[EMPTY])
}

fn error(pdf: &[u8], options: &Options) -> PdfError {
    match pending(pdf, "signer-rsa", RSA_SHA256, options) {
        Err(Error::Pdf(error)) => error,
        other => panic!("a PDF error expected, not {other:?}"),
    }
}

fn names(pdf: &[u8]) -> Vec<(String, bool)> {
    let document = Document::open(pdf).unwrap();
    let fields = document.signature_fields().iter();
    fields
        .map(|field| (field.name().to_owned(), field.signature().is_some()))
        .collect()
}

fn appended(signed: &[u8], pdf: &[u8]) -> String {
    assert!(signed.starts_with(pdf));
    String::from_utf8_lossy(&signed[pdf.len()..]).into_owned()
}

#[test]
fn an_existing_field_is_signed_and_the_rest_of_it_stays() {
    let pdf = simple();

    let signed = sign(&pdf, &Options::default().field("Sign"));

    assert_eq!(names(&signed), [("Sign".to_owned(), true)]);
    let revision = appended(&signed, &pdf);
    assert!(revision.contains("/Rect [10 20 110 70]"), "{revision}");
    assert!(revision.contains("/F 4"), "{revision}");
    assert!(!revision.contains("/MediaBox"), "{revision}");
    assert!(revision.contains("/SigFlags 3"), "{revision}");
}

#[test]
fn a_nested_field_is_signed_by_its_full_name() {
    let pdf = with_fields(
        "<< /Fields [4 0 R] >>",
        &["<< /T (Form) /Kids [5 0 R] >>", NESTED_FIELD],
    );

    let signed = sign(&pdf, &Options::default().field("Form.Sign"));

    assert_eq!(names(&signed), [("Form.Sign".to_owned(), true)]);
    assert_eq!(
        error(&pdf, &Options::default().field("Sign")),
        PdfError::FieldNotFound("Sign".into())
    );
}

#[test]
fn a_widget_that_is_an_object_of_its_own_is_left_as_it_was() {
    let pdf = with_fields(
        "<< /Fields [4 0 R] >>",
        &["<< /FT /Sig /T (Sign) /Kids [5 0 R] >>", WIDGET],
    );

    let signed = sign(&pdf, &Options::default().field("Sign"));

    assert_eq!(names(&signed), [("Sign".to_owned(), true)]);
    let revision = appended(&signed, &pdf);
    assert!(!revision.contains("/Rect"), "{revision}");
}

#[test]
fn a_field_that_cannot_be_signed_is_refused_before_any_data_to_sign() {
    let text = with_fields(
        "<< /Fields [4 0 R 5 0 R] >>",
        &[EMPTY, "<< /FT /Tx /T (Notes) >>"],
    );
    let signed = sign(&simple(), &Options::default().field("Sign"));
    for (pdf, name, expected) in [
        (&text, "Missing", PdfError::FieldNotFound("Missing".into())),
        (&text, "Notes", PdfError::NotASignatureField("Notes".into())),
        (&signed, "Sign", PdfError::FieldAlreadySigned("Sign".into())),
    ] {
        assert_eq!(error(pdf, &Options::default().field(name)), expected);
    }
}

fn seeded(seed: &str) -> Vec<u8> {
    with_fields(
        "<< /Fields [4 0 R] >>",
        &[&format!(
            "<< /FT /Sig /T (Sign) /SV << /Type /SV {seed} >> >>"
        )],
    )
}

#[test]
fn a_required_seed_value_that_is_not_met_is_refused_with_its_name() {
    let reason = Options::default().field("Sign").reason("Other");
    for (seed, options, name) in [
        ("/Ff 8 /Reason [(Approval)]", reason.clone(), "/Reason"),
        (
            "/Ff 8 /Reason [(Approval)]",
            Options::default().field("Sign"),
            "/Reason",
        ),
        (
            "/Ff 1 /Filter /Other",
            Options::default().field("Sign"),
            "/Filter",
        ),
        (
            "/Ff 2 /SubFilter [/adbe.pkcs7.detached]",
            Options::default().field("Sign"),
            "/SubFilter",
        ),
        (
            "/Ff 64 /DigestMethod [/SHA384]",
            Options::default().field("Sign"),
            "/DigestMethod",
        ),
        (
            "/Ff 32 /AddRevInfo true",
            Options::default().field("Sign"),
            "/AddRevInfo",
        ),
        (
            "/Ff 16 /LegalAttestation [(Yes)]",
            Options::default().field("Sign"),
            "/LegalAttestation",
        ),
        ("/Ff 4 /V 3", Options::default().field("Sign"), "/V"),
        (
            "/Ff 1 /TimeStamp << /URL (http://tsa.example) /Ff 1 >>",
            Options::default().field("Sign"),
            "/TimeStamp",
        ),
    ] {
        let expected = PdfError::SeedValueNotMet(name.into());
        assert_eq!(error(&seeded(seed), &options), expected, "{seed}");
    }
}

#[test]
fn the_certification_that_the_seed_values_ask_for_has_to_be_the_one_given() {
    let levels = [
        None,
        Some(CertificationLevel::NoChanges),
        Some(CertificationLevel::FormFilling),
        Some(CertificationLevel::Annotations),
    ];
    for (given, level) in (0..).zip(levels) {
        let options = Options::default().field("Sign");
        let options = match level {
            Some(level) => options.certify(level),
            None => options,
        };
        for flags in ["", "/Ff 127"] {
            for wanted in 0..=4 {
                let pdf = seeded(&format!("{flags} /MDP << /P {wanted} >>"));
                if wanted == given {
                    sign(&pdf, &options);
                } else {
                    let expected = PdfError::SeedValueNotMet("/MDP".into());
                    assert_eq!(error(&pdf, &options), expected, "{wanted} {level:?}");
                }
            }
            sign(&seeded(&format!("{flags} /MDP << >>")), &options);
        }
    }
    for (seed, entry) in [("/MDP 2", "/MDP"), ("/MDP << /P /Two >>", "/P")] {
        let options = Options::default().field("Sign");
        let expected = PdfError::InvalidEntry(entry);
        assert_eq!(error(&seeded(seed), &options), expected);
    }
}

#[test]
fn a_required_seed_value_that_is_not_known_is_refused_with_its_name() {
    for (seed, name) in [
        ("/Ff 256", "/Ff bit 9"),
        ("/Cert << /Ff 1 /Subject [(x)] >>", "/Cert"),
    ] {
        let expected = PdfError::SeedValueUnknown(name.into());
        let options = Options::default().field("Sign");
        assert_eq!(error(&seeded(seed), &options), expected, "{seed}");
    }
}

#[test]
fn a_seed_value_that_is_met_or_optional_is_no_obstacle() {
    let options = Options::default().field("Sign");
    for seed in [
        "/Ff 0 /Reason [(Approval)] /Filter /Other /DigestMethod [/SHA1]",
        "/Reason [(Approval)] /SubFilter [/Other]",
        "/Ff 1 /Filter /Adobe.PPKLite",
        "/Ff 2 /SubFilter [/adbe.pkcs7.detached /ETSI.CAdES.detached]",
        "/Ff 64 /DigestMethod [/SHA1 /SHA256]",
        "/Ff 32 /AddRevInfo false",
        "/Ff 16 /LegalAttestation []",
        "/Ff 4 /V 2",
        "/Ff 8 /Reason [(.)]",
        "/Ff 1 /TimeStamp << /URL (http://tsa.example) >>",
    ] {
        sign(&seeded(seed), &options);
    }
    let reason = Options::default().field("Sign").reason("Approval");
    sign(&seeded("/Ff 8 /Reason [(Approval) (Review)]"), &reason);
}

#[test]
fn every_existing_field_matches_its_golden_vector() {
    let nested = with_fields(
        "<< /Fields [4 0 R] >>",
        &["<< /T (Form) /Kids [5 0 R] >>", NESTED_FIELD],
    );
    let widget = with_fields(
        "<< /Fields [4 0 R] >>",
        &["<< /FT /Sig /T (Sign) /Kids [5 0 R] >>", WIDGET],
    );
    for (name, pdf, field) in [
        ("simple", simple(), "Sign"),
        ("nested", nested, "Form.Sign"),
        ("widget", widget, "Sign"),
    ] {
        let signed = sign(&pdf, &Options::default().field(field));
        assert_golden(&format!("pades/bb-existing-field-{name}.pdf"), &signed);
    }
}

#[test]
fn tampered_copies_match_their_golden_vectors() {
    let signed = sign(&simple(), &Options::default().field("Sign"));
    let rect = "/Rect [10 20 110 70]";
    // The field is in the PDF before the signature and again in its revision: change the last one.
    let at = signed
        .windows(rect.len())
        .rposition(|window| window == rect.as_bytes())
        .unwrap();
    let mut field = signed.clone();
    field[at + 17] = b'1';
    assert_golden("pades/bb-existing-field-tampered-field.pdf", &field);
    let flags = replace(&signed, "/SigFlags 3", "/SigFlags 1");
    assert_golden("pades/bb-existing-field-tampered-form.pdf", &flags);
}
