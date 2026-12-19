//! Signing a field with a `/Lock` and respecting the locks of earlier signatures.

use crate::common;

use common::pades::{RSA_SHA256, pending, sign, sign_with};
use common::pdf::{one_page, replace};
use common::{FixedRng, assert_golden};
use rades::pades::{CertificationLevel, Document, Options, PdfError};
use rades::{DigestAlgorithm, Error, SignatureAlgorithm};

const WIDGET: &str = "/Type /Annot /Subtype /Widget /FT /Sig /F 132 /Rect [0 0 0 0] /P 3 0 R";

const LOCKS: [(&str, &str); 3] = [
    ("all", "/Action /All"),
    ("include", "/Action /Include /Fields [(Notes) (Form)]"),
    (
        "exclude",
        "/Action /Exclude /Fields [(Review) (Signature1)]",
    ),
];

/// A PDF with an empty field `Approval` with this lock, an empty field `Review` and a text field.
fn with_lock(lock: &str) -> Vec<u8> {
    one_page(
        "/AcroForm << /Fields [4 0 R 5 0 R 6 0 R] >>",
        &[
            (4, &format!("<< {WIDGET} /T (Approval) /Lock 7 0 R >>")),
            (5, &format!("<< {WIDGET} /T (Review) >>")),
            (6, "<< /FT /Tx /T (Notes) >>"),
            (7, &format!("<< /Type /SigFieldLock {lock} >>")),
        ],
    )
    .build()
}

fn field(name: &str) -> Options {
    Options::default().field(name)
}

/// What `signed` has after `pdf`.
fn appended(signed: &[u8], pdf: &[u8]) -> String {
    assert!(signed.starts_with(pdf));
    String::from_utf8_lossy(&signed[pdf.len()..]).into_owned()
}

fn field_mdp(lock: &str) -> String {
    format!(
        "<< /Type /SigRef /TransformMethod /FieldMDP /TransformParams \
         << /Type /TransformParams {lock} /V /1.2 >> /Data 1 0 R >>"
    )
}

#[test]
fn a_lock_is_copied_to_the_reference_of_the_signature() {
    for (_, lock) in LOCKS {
        let pdf = with_lock(lock);
        // A permission of the lock is no parameter of FieldMDP.
        for pdf in [pdf, with_lock(&format!("{lock} /P 2"))] {
            let revision = appended(&sign(&pdf, &field("Approval")), &pdf);
            let expected = format!("/Reference [{}] /V 1 ", field_mdp(lock));
            assert!(revision.contains(&expected), "{revision}");
            assert!(revision.contains("/Lock 7 0 R"), "{revision}");
        }
    }
}

#[test]
fn the_values_of_the_lock_may_be_references_and_are_written_direct() {
    let pdf = one_page(
        "/AcroForm << /Fields [4 0 R] >>",
        &[
            (
                4,
                "<< /FT /Sig /T (Sign) /Lock << /Action 5 0 R /Fields 6 0 R >> >>",
            ),
            (5, "/Include"),
            (6, "[7 0 R <FEFF00F1>]"),
            (7, "(Notes)"),
        ],
    )
    .build();

    let revision = appended(&sign(&pdf, &field("Sign")), &pdf);

    let expected = field_mdp("/Action /Include /Fields [(Notes) <feff00f1>]");
    assert!(revision.contains(&expected), "{revision}");
}

#[test]
fn a_certification_in_a_field_with_a_lock_has_both_references() {
    let pdf = with_lock("/Action /All");
    let options = field("Approval").certify(CertificationLevel::FormFilling);

    let signed = sign(&pdf, &options);

    let revision = appended(&signed, &pdf);
    let expected = format!(
        "/Reference [<< /Type /SigRef /TransformMethod /DocMDP /TransformParams \
         << /Type /TransformParams /P 2 /V /1.2 >> >> {}] /V 1 ",
        field_mdp("/Action /All")
    );
    assert!(revision.contains(&expected), "{revision}");
    let level = Document::open(&signed).unwrap().certification();
    assert_eq!(level, Some(CertificationLevel::FormFilling));
}

fn error(pdf: &[u8], options: &Options) -> PdfError {
    match pending(pdf, "signer-rsa", RSA_SHA256, options) {
        Err(Error::Pdf(error)) => error,
        Err(other) => panic!("a PDF error expected, not {other:?}"),
        Ok(_) => panic!("a PDF error expected, not a signature"),
    }
}

#[test]
fn a_damaged_lock_is_not_signed() {
    for (lock, expected) in [
        ("", PdfError::MissingEntry("/Action")),
        ("/Action /Some", PdfError::InvalidEntry("/Action")),
        ("/Action /Include", PdfError::MissingEntry("/Fields")),
        ("/Action /Exclude", PdfError::MissingEntry("/Fields")),
        (
            "/Action /Include /Fields (Notes)",
            PdfError::InvalidEntry("/Fields"),
        ),
        (
            "/Action /Include /Fields [/Notes]",
            PdfError::InvalidEntry("/Fields"),
        ),
    ] {
        assert_eq!(
            error(&with_lock(lock), &field("Approval")),
            expected,
            "{lock}"
        );
    }
    let pdf = one_page(
        "/AcroForm << /Fields [4 0 R] >>",
        &[(4, "<< /FT /Sig /T (Sign) /Lock /All >>")],
    )
    .build();
    assert_eq!(error(&pdf, &field("Sign")), PdfError::InvalidEntry("/Lock"));
}

/// A PDF with a signed field `Signed` with these entries, whose signature has those, and two empty
/// fields, `Other` and `Form.Sign`.
fn signed_before(field: &str, signature: &str) -> Vec<u8> {
    one_page(
        "/AcroForm << /Fields [4 0 R 6 0 R 7 0 R] >>",
        &[
            (4, &format!("<< /FT /Sig /T (Signed) /V 5 0 R {field} >>")),
            (5, &format!("<< /Type /Sig {signature} >>")),
            (6, "<< /FT /Sig /T (Other) >>"),
            (7, "<< /T (Form) /Kids [8 0 R] >>"),
            (8, "<< /FT /Sig /T (Sign) /Parent 7 0 R >>"),
        ],
    )
    .build()
}

fn in_field(lock: &str) -> Vec<u8> {
    signed_before(&format!("/Lock << /Type /SigFieldLock {lock} >>"), "")
}

fn in_signature(lock: &str) -> Vec<u8> {
    signed_before("", &format!("/Reference [{}]", field_mdp(lock)))
}

#[test]
fn a_field_locked_by_an_earlier_signature_is_refused_and_no_other() {
    let (other, nested, new) = ("Other", "Form.Sign", "Extra");
    let cases: [(&str, &[&str]); 12] = [
        ("/Action /All", &[other, nested, new]),
        ("/Action /Include /Fields []", &[]),
        ("/Action /Include /Fields [(Other)]", &[other]),
        (
            "/Action /Include /Fields [<FEFF004F0074006800650072>]",
            &[other],
        ),
        ("/Action /Include /Fields [(Form.Sign)]", &[nested]),
        ("/Action /Include /Fields [(Form) (Extra)]", &[nested, new]),
        ("/Action /Include /Fields [(Oth) (For) (Sign)]", &[]),
        ("/Action /Exclude /Fields []", &[other, nested, new]),
        ("/Action /Exclude /Fields [(Other)]", &[nested, new]),
        ("/Action /Exclude /Fields [(Form)]", &[other, new]),
        ("/Action /Exclude /Fields [(Form.Sign) (Extra)]", &[other]),
        (
            "/Action /Exclude /Fields [(Form.Other) (Oth)]",
            &[other, nested, new],
        ),
    ];
    for (lock, locked) in cases {
        for pdf in [in_field(lock), in_signature(lock)] {
            for (name, options) in [
                (other, field(other)),
                (nested, field(nested)),
                (new, Options::default().new_field(new)),
            ] {
                if locked.contains(&name) {
                    let expected = PdfError::FieldLocked(name.into());
                    assert_eq!(error(&pdf, &options), expected, "{lock}");
                } else {
                    sign(&pdf, &options);
                }
            }
        }
    }
}

#[test]
fn a_field_that_the_lock_reaches_is_refused_whatever_its_name() {
    for pdf in [in_field("/Action /All"), in_signature("/Action /All")] {
        let expected = PdfError::FieldLocked("Signature1".into());
        assert_eq!(error(&pdf, &Options::default()), expected);
    }
}

#[test]
fn the_first_free_name_is_one_that_no_lock_reaches() {
    for (lock, name) in [
        (
            "/Action /Include /Fields [(Signature1) (Signature2)]",
            "Signature3",
        ),
        ("/Action /Include /Fields [(Signature2)]", "Signature1"),
        (
            "/Action /Exclude /Fields [(Other) (Signature2)]",
            "Signature2",
        ),
        ("/Action /Exclude /Fields [(Signature500)]", "Signature500"),
        (
            "/Action /Exclude /Fields [(Signature10) (Signature9)]",
            "Signature9",
        ),
        (
            "/Action /Exclude /Fields [(Signature2) (Signature3) (Signature4)]",
            "Signature2",
        ),
        (
            "/Action /Exclude /Fields [(Signature0) (Signature007) (Signature+5) (Signature12)]",
            "Signature12",
        ),
    ] {
        for pdf in [in_field(lock), in_signature(lock)] {
            let signed = sign(&pdf, &Options::default());
            let document = Document::open(&signed).unwrap();
            let last = document.signature_fields().last().unwrap();
            assert_eq!(last.name(), name, "{lock}");
        }
    }
    let exclude = in_field("/Action /Exclude /Fields [(Other)]");
    let expected = PdfError::FieldLocked("Signature1".into());
    assert_eq!(error(&exclude, &Options::default()), expected);
}

#[test]
fn a_name_in_use_is_skipped_when_an_exclude_lists_it() {
    let lock = "/Action /Exclude /Fields [(Signature500) (Signature600)]";
    let pdf = one_page(
        "/AcroForm << /Fields [4 0 R 6 0 R] >>",
        &[
            (
                4,
                &format!(
                    "<< /FT /Sig /T (Signed) /V 5 0 R /Lock << /Type /SigFieldLock {lock} >> >>"
                ),
            ),
            (5, "<< /Type /Sig >>"),
            (6, "<< /FT /Sig /T (Signature500) >>"),
        ],
    )
    .build();
    let signed = sign(&pdf, &Options::default());
    let document = Document::open(&signed).unwrap();
    let last = document.signature_fields().last().unwrap();
    assert_eq!(last.name(), "Signature600");
}

#[test]
fn the_name_is_one_that_every_lock_allows() {
    let lock = |fields: &str| field_mdp(&format!("/Action /Exclude /Fields [{fields}]"));
    let include = field_mdp("/Action /Include /Fields [(Signature5)]");
    for (references, name) in [
        (
            format!(
                "{} {}",
                lock("(Signature3) (Signature7)"),
                lock("(Signature7) (Signature9)")
            ),
            Some("Signature7"),
        ),
        (
            format!("{} {include}", lock("(Signature5) (Signature8)")),
            Some("Signature8"),
        ),
        (
            format!("{} {}", lock("(Signature3)"), lock("(Signature4)")),
            None,
        ),
    ] {
        let pdf = signed_before("", &format!("/Reference [{references}]"));
        if let Some(name) = name {
            let signed = sign(&pdf, &Options::default());
            let document = Document::open(&signed).unwrap();
            assert_eq!(document.signature_fields().last().unwrap().name(), name);
        } else {
            let expected = PdfError::FieldLocked("Signature1".into());
            assert_eq!(error(&pdf, &Options::default()), expected);
        }
    }
}

#[test]
fn many_repeated_locks_do_not_make_the_search_quadratic() {
    let lock = |name: &str| field_mdp(&format!("/Action /Exclude /Fields [({name})]"));
    let references = format!("{}{}", lock("Signature1").repeat(20_000), lock("Other"));
    let pdf = signed_before("", &format!("/Reference [{references}]"));
    let expected = PdfError::FieldLocked("Signature1".into());
    assert_eq!(error(&pdf, &Options::default()), expected);
}

#[test]
fn an_exclude_that_lists_no_signature_n_refuses_the_signature() {
    for fields in [
        "(Signature)",
        "(Signature0)",
        "(Signature007)",
        "(Signature+5)",
        "(Approval)",
    ] {
        let pdf = in_field(&format!("/Action /Exclude /Fields [{fields}]"));
        let expected = PdfError::FieldLocked("Signature1".into());
        assert_eq!(error(&pdf, &Options::default()), expected, "{fields}");
    }
}

#[test]
fn a_very_large_number_is_a_name_like_any_other() {
    let name = "Signature18446744073709551616000";
    let pdf = in_field(&format!("/Action /Exclude /Fields [({name})]"));
    let signed = sign(&pdf, &Options::default());
    let document = Document::open(&signed).unwrap();
    assert_eq!(document.signature_fields().last().unwrap().name(), name);
}

#[test]
fn every_lock_of_a_signed_field_counts() {
    let lock = |name: &str| field_mdp(&format!("/Action /Include /Fields [({name})]"));
    let pdf = signed_before(
        "/Lock << /Action /Include /Fields [(Extra)] >>",
        &format!("/Reference [{} {}]", lock("Form"), lock("Other")),
    );
    for (name, options) in [
        ("Other", field("Other")),
        ("Form.Sign", field("Form.Sign")),
        ("Extra", Options::default().new_field("Extra")),
    ] {
        let expected = PdfError::FieldLocked(name.into());
        assert_eq!(error(&pdf, &options), expected);
    }
}

#[test]
fn the_lock_of_an_empty_field_has_no_effect_until_it_is_signed() {
    let pdf = with_lock("/Action /All");
    let review = sign(&pdf, &field("Review"));
    sign(&review, &field("Approval"));

    let approval = sign(&pdf, &field("Approval"));
    for (name, options) in [
        ("Review", field("Review")),
        ("Signature1", Options::default()),
    ] {
        let expected = PdfError::FieldLocked(name.into());
        assert_eq!(error(&approval, &options), expected);
    }
}

#[test]
fn a_damaged_lock_of_a_signed_field_lets_the_pdf_open_but_not_be_signed() {
    let no_params = "/Reference [<< /TransformMethod /FieldMDP >>]";
    for (pdf, expected) in [
        (in_field("/Action /Some"), PdfError::InvalidEntry("/Action")),
        (
            in_signature("/Action /Include"),
            PdfError::MissingEntry("/Fields"),
        ),
        (
            signed_before("/Lock /All", ""),
            PdfError::InvalidEntry("/Lock"),
        ),
        (
            signed_before("", no_params),
            PdfError::MissingEntry("/TransformParams"),
        ),
    ] {
        for options in [Options::default(), field("Other")] {
            assert_eq!(error(&pdf, &options), expected);
        }
    }
}

#[test]
fn a_signed_field_whose_lock_allows_no_changes_stops_any_later_signature() {
    let none = "/Action /Include /Fields [(Signed)]";
    let signed = sign(&with_lock(&format!("{none} /P 1")), &field("Approval"));
    for (pdf, locking, empty) in [
        (in_field(&format!("{none} /P 1")), "Signed", "Other"),
        (signed, "Approval", "Review"),
    ] {
        for options in [Options::default(), field(empty)] {
            let expected = PdfError::LockedAgainstChanges(locking.into());
            assert_eq!(error(&pdf, &options), expected);
        }
    }
    for p in ["2", "3", "null"] {
        sign(&in_field(&format!("{none} /P {p}")), &Options::default());
    }
    let pdf = in_field(&format!("{none} /P /None"));
    let expected = PdfError::InvalidEntry("/P");
    assert_eq!(error(&pdf, &Options::default()), expected);
}

fn approve(pdf: &[u8], options: &Options) -> Vec<u8> {
    let algorithm = SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256);
    sign_with(pdf, "signer-ecdsa", algorithm, options)
}

#[test]
fn every_lock_matches_its_golden_vector() {
    for (name, lock) in LOCKS {
        let signed = sign(&with_lock(lock), &field("Approval"));
        assert_golden(&format!("pades/lock-{name}.pdf"), &signed);
        if name == "all" {
            continue;
        }
        let existing = approve(&signed, &field("Review"));
        let golden = format!("pades/lock-{name}-then-existing-field.pdf");
        assert_golden(&golden, &existing);
        let new = approve(&signed, &Options::default());
        assert_golden(&format!("pades/lock-{name}-then-new-field.pdf"), &new);
    }
}

#[test]
fn a_certification_in_a_field_with_a_lock_matches_its_golden_vector() {
    let options = field("Approval").certify(CertificationLevel::FormFilling);
    let signed = sign(&with_lock(LOCKS[1].1), &options);
    assert_golden("pades/lock-certified.pdf", &signed);
}

#[test]
fn tampered_copies_match_their_golden_vectors() {
    let signed = sign(&with_lock(LOCKS[1].1), &field("Approval"));
    let reference = "/TransformParams << /Type /TransformParams /Action /Include /Fields [(Notes)";
    let other = reference.replace("Notes", "Nodes");
    let tampered = replace(&signed, reference, &other);
    assert_golden("pades/lock-include-tampered-reference.pdf", &tampered);
    let lock = "/Type /SigFieldLock /Action /Include /Fields [(Notes)";
    let tampered = replace(&signed, lock, &lock.replace("Notes", "Nodes"));
    assert_golden("pades/lock-include-tampered-lock.pdf", &tampered);
}

#[test]
fn a_locked_signature_still_takes_a_time_stamp() {
    let pdf = with_lock("/Action /All /P 1");
    let signed = sign(&pdf, &field("Approval").time_stamp_allowance(4096));
    let document = Document::open(&signed).unwrap();
    let rng = &mut FixedRng(7);
    let request =
        document.signature_time_stamp_request("Approval", DigestAlgorithm::Sha256, None, rng);
    assert!(request.is_ok(), "{:?}", request.err());
}
