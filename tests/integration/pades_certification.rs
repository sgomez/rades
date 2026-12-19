//! Certifying a PDF and respecting the certification it has.

use crate::common;

use common::assert_golden;
use common::pades::{RSA_SHA256, pending, sign, sign_with};
use common::pdf::{one_page, replace};
use rades::pades::{CertificationLevel, Document, Options, PdfError};
use rades::{DigestAlgorithm, Error, SignatureAlgorithm};

const ECDSA_SHA256: SignatureAlgorithm = SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256);
const LEVELS: [(u8, CertificationLevel); 3] = [
    (1, CertificationLevel::NoChanges),
    (2, CertificationLevel::FormFilling),
    (3, CertificationLevel::Annotations),
];

fn blank() -> Vec<u8> {
    one_page("", &[]).build()
}

fn certify(level: CertificationLevel) -> Options {
    Options::default().certify(level)
}

/// A PDF with an empty field `Approval`, to be certified in another one.
fn with_empty_field() -> Vec<u8> {
    one_page(
        "/AcroForm << /Fields [4 0 R] >>",
        &[(
            4,
            "<< /Type /Annot /Subtype /Widget /FT /Sig /T (Approval) /F 132 \
             /Rect [0 0 0 0] /P 3 0 R >>",
        )],
    )
    .build()
}

fn approve(pdf: &[u8], options: &Options) -> Vec<u8> {
    sign_with(pdf, "signer-ecdsa", ECDSA_SHA256, options)
}

fn error(pdf: &[u8], options: &Options) -> PdfError {
    match pending(pdf, "signer-rsa", RSA_SHA256, options) {
        Err(Error::Pdf(error)) => error,
        Err(other) => panic!("a PDF error expected, not {other:?}"),
        Ok(_) => panic!("a PDF error expected, not a signature"),
    }
}

/// What `signed` has after `pdf`.
fn appended(signed: &[u8], pdf: &[u8]) -> String {
    assert!(signed.starts_with(pdf));
    String::from_utf8_lossy(&signed[pdf.len()..]).into_owned()
}

#[test]
fn a_certification_is_in_the_signature_and_in_the_catalog_and_reads_back() {
    for (p, level) in LEVELS {
        let signed = sign(&blank(), &certify(level));

        let revision = appended(&signed, &blank());
        let reference = format!(
            "/Reference [<< /Type /SigRef /TransformMethod /DocMDP \
             /TransformParams << /Type /TransformParams /P {p} /V /1.2 >> >>] /V 1 "
        );
        assert!(revision.contains(&reference), "{revision}");
        assert!(
            revision.contains("/Perms << /DocMDP 4 0 R >>"),
            "{revision}"
        );
        assert!(revision.contains("\n4 0 obj\n<< /Type /Sig "), "{revision}");
        let document = Document::open(&signed).unwrap();
        assert_eq!(document.certification(), Some(level));
    }
}

#[test]
fn the_other_permissions_of_the_catalog_stay() {
    let rights = (4, "<< /Type /Sig /Filter /Adobe.PPKLite >>");
    let direct = one_page("/Perms << /UR3 4 0 R >>", &[rights]).build();
    let referenced = one_page("/Perms 5 0 R", &[rights, (5, "<< /UR3 4 0 R >>")]).build();
    for (pdf, expected) in [
        (direct, "/Perms << /UR3 4 0 R /DocMDP 5 0 R >>"),
        (referenced, "\n5 0 obj\n<< /UR3 4 0 R /DocMDP 6 0 R >>"),
    ] {
        let signed = sign(&pdf, &certify(CertificationLevel::FormFilling));
        let revision = appended(&signed, &pdf);
        assert!(revision.contains(expected), "{revision}");
        let document = Document::open(&signed).unwrap();
        let level = document.certification();
        assert_eq!(level, Some(CertificationLevel::FormFilling));
    }
}

#[test]
fn a_certification_that_allows_signing_is_followed_by_signatures() {
    for level in [
        CertificationLevel::FormFilling,
        CertificationLevel::Annotations,
    ] {
        let certified = sign(&with_empty_field(), &certify(level));
        let existing = approve(&certified, &Options::default().field("Approval"));
        let new = approve(&existing, &Options::default());

        assert!(existing.starts_with(&certified));
        assert!(new.starts_with(&existing));
        let document = Document::open(&new).unwrap();
        assert_eq!(document.certification(), Some(level));
        let fields = document.signature_fields();
        assert_eq!(fields.len(), 3);
        assert!(fields.iter().all(|field| field.signature().is_some()));
    }
}

/// A PDF with an empty field, a field with the signature 6 and these entries, and the signature 7
/// in no field, which certifies at `/P` 1.
fn certified(catalog: &str, signature: &str) -> Vec<u8> {
    one_page(
        &format!("/AcroForm << /Fields [4 0 R 5 0 R 8 0 R] >> {catalog}"),
        &[
            (4, "<< /FT /Sig /T (Empty) >>"),
            (5, "<< /FT /Sig /T (First) /V 6 0 R >>"),
            (6, &format!("<< /Type /Sig {signature} >>")),
            (7, &format!("<< /Type /Sig {} >>", reference("1"))),
            (8, "<< /FT /Sig /T (Second) /V 9 0 R >>"),
            (9, "<< /Type /Sig >>"),
        ],
    )
    .build()
}

fn reference(p: &str) -> String {
    format!("/Reference [<< /TransformMethod /DocMDP /TransformParams << /P {p} >> >>]")
}

#[test]
fn a_certification_that_forbids_signing_is_respected_wherever_it_is() {
    let against = PdfError::CertifiedAgainstChanges;
    let unknown = PdfError::UnknownCertificationLevel;
    let perms = "/Perms << /DocMDP 6 0 R >>";
    let orphan = "/Perms << /DocMDP 7 0 R >>";
    let rades = sign(&with_empty_field(), &certify(CertificationLevel::NoChanges));
    for (pdf, expected) in [
        (certified("", &reference("1")), &against),
        (certified(perms, &reference("1")), &against),
        (certified(orphan, ""), &against),
        (certified(orphan, &reference("3")), &against),
        (certified("", &reference("0")), &unknown(0)),
        (certified(perms, &reference("4")), &unknown(4)),
        (certified("", &reference("-1")), &unknown(-1)),
    ] {
        for options in [Options::default(), Options::default().field("Empty")] {
            assert_eq!(&error(&pdf, &options), expected);
        }
    }
    for options in [Options::default(), Options::default().field("Approval")] {
        assert_eq!(error(&rades, &options), against);
    }
}

#[test]
fn the_signature_that_perms_names_does_not_hide_another_that_forbids_signing() {
    let pdf = one_page(
        "/AcroForm << /Fields [4 0 R 5 0 R] >> /Perms << /DocMDP 6 0 R >>",
        &[
            (4, "<< /FT /Sig /T (First) /V 6 0 R >>"),
            (5, "<< /FT /Sig /T (Second) /V 7 0 R >>"),
            (6, &format!("<< /Type /Sig {} >>", reference("2"))),
            (7, &format!("<< /Type /Sig {} >>", reference("1"))),
        ],
    )
    .build();

    let level = Document::open(&pdf).unwrap().certification();
    assert_eq!(level, Some(CertificationLevel::FormFilling));
    let expected = PdfError::CertifiedAgainstChanges;
    assert_eq!(error(&pdf, &Options::default()), expected);
}

#[test]
fn a_pdf_with_a_signature_or_a_document_time_stamp_is_not_certified() {
    let held = |dictionary: &str| {
        one_page(
            "/AcroForm << /Fields [4 0 R] >>",
            &[(4, "<< /FT /Sig /T (First) /V 5 0 R >>"), (5, dictionary)],
        )
        .build()
    };
    let in_perms = one_page("/Perms << /DocMDP 4 0 R >>", &[(4, "<< /Type /Sig >>")]);
    for pdf in [
        sign(&blank(), &Options::default()),
        sign(&blank(), &certify(CertificationLevel::FormFilling)),
        held("<< /Type /DocTimeStamp /SubFilter /ETSI.RFC3161 >>"),
        held("<< /Type /Sig /SubFilter /Vendor.Custom >>"),
        in_perms.build(),
    ] {
        for (_, level) in LEVELS {
            assert_eq!(
                error(&pdf, &certify(level)),
                PdfError::CertificationNotFirst
            );
        }
    }
}

#[test]
fn a_level_outside_the_standard_is_not_written() {
    let options = certify(CertificationLevel::Unknown(4));
    let expected = PdfError::UnknownCertificationLevel(4);
    assert_eq!(error(&blank(), &options), expected);
}

#[test]
fn every_certification_matches_its_golden_vector() {
    for (p, level) in LEVELS {
        let signed = sign(&with_empty_field(), &certify(level));
        assert_golden(&format!("pades/certified-{p}.pdf"), &signed);
        if level == CertificationLevel::NoChanges {
            continue;
        }
        let new = approve(&signed, &Options::default());
        assert_golden(&format!("pades/certified-{p}-then-new-field.pdf"), &new);
        let existing = approve(&signed, &Options::default().field("Approval"));
        let name = format!("pades/certified-{p}-then-existing-field.pdf");
        assert_golden(&name, &existing);
    }
}

#[test]
fn tampered_copies_match_their_golden_vectors() {
    let options = certify(CertificationLevel::NoChanges);
    let signed = sign(&with_empty_field(), &options);
    let level = replace(&signed, "/P 1 /V /1.2", "/P 3 /V /1.2");
    assert_golden("pades/certified-1-tampered-level.pdf", &level);
    let perms = replace(&signed, "/Perms << /DocMDP", "/Perms << /DocMDq");
    assert_golden("pades/certified-1-tampered-perms.pdf", &perms);
}
