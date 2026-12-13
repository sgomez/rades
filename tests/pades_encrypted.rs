//! Opening PDFs that other programs encrypted.

mod common;

use common::encrypted::{Encrypted, FILES, both};
use common::pades::{RSA_SHA256, pending};
use common::{FixedRng, read};
use rades::pades::{Document, Options, PdfError};
use rades::{DigestAlgorithm, Error};

fn open<'a>(bytes: &'a [u8], password: Option<&str>) -> Result<Document<'a>, Error> {
    match password {
        None => Document::open(bytes),
        Some(password) => Document::open_with_password(bytes, password),
    }
}

/// Everything `document` tells that does not depend on the bytes around it.
fn facts(document: &Document<'_>) -> String {
    let fields = document.signature_fields().iter();
    let fields: Vec<_> = fields
        .map(|field| (field.name(), field.signature(), field.position()))
        .collect();
    format!(
        "{fields:?} {:?} {:?} {:?} {} {}",
        document.pages(),
        document.version(),
        document.certification(),
        document.has_xfa(),
        document.has_validation_data()
    )
}

#[track_caller]
fn assert_like_plain(name: &str, passwords: &[Option<&str>]) {
    for (bytes, plain) in both(name).iter().zip(both("plain")) {
        let plain = Document::open(&plain).unwrap();
        assert!(!plain.is_encrypted());
        assert_eq!(
            plain.signature_fields()[1].signature().unwrap().reason(),
            Some("Razón Ж")
        );
        for password in passwords {
            let document = open(bytes, *password);
            let document = document.unwrap_or_else(|error| panic!("{name} {password:?}: {error}"));
            assert!(document.is_encrypted());
            assert_eq!(facts(&document), facts(&plain), "{name} {password:?}");
        }
    }
}

#[test]
fn either_password_opens_with_the_facts_of_the_plain_twin() {
    for name in FILES {
        assert_like_plain(name, &[Some("user"), Some("owner")]);
    }
}

#[test]
fn an_empty_user_password_needs_none() {
    for name in ["aes-128-empty", "aes-256-empty"] {
        assert_like_plain(name, &[None, Some(""), Some("owner")]);
    }
}

#[test]
fn a_password_is_read_in_pdf_doc_encoding() {
    assert_like_plain("rc4-128-accents", &[Some("año €"), Some("owner")]);
    for bytes in both("rc4-128-accents") {
        for other in ["ano €", "año Ж"] {
            let error = open(&bytes, Some(other)).err();
            assert_eq!(error, Some(PdfError::WrongPassword.into()), "{other}");
        }
    }
}

#[test]
fn a_password_of_revision_6_is_read_in_utf_8() {
    assert_like_plain("aes-256-accents", &[Some("contraseña única")]);
    for bytes in both("aes-256-accents") {
        for other in ["contrasena unica", "contrasen\u{303}a u\u{301}nica"] {
            let error = open(&bytes, Some(other)).err();
            assert_eq!(error, Some(PdfError::WrongPassword.into()), "{other}");
        }
    }
}

#[test]
fn a_password_of_revision_6_is_cut_to_127_bytes_of_utf_8() {
    let start = "a".repeat(126);
    let [whole, other_end, one_less, other_last] =
        ["ñandú", "ñ", "", "n"].map(|end| format!("{start}{end}"));
    assert_like_plain("aes-256-long", &[Some(&whole), Some(&other_end)]);
    for bytes in both("aes-256-long") {
        for other in [&one_less, &other_last] {
            let error = open(&bytes, Some(other)).err();
            assert_eq!(error, Some(PdfError::WrongPassword.into()), "{other}");
        }
    }
}

#[test]
fn a_password_that_saslprep_changes_does_not_open() {
    for bytes in both("aes-256-saslprep") {
        let error = open(&bytes, Some("1ª")).err();
        assert_eq!(error, Some(PdfError::WrongPassword.into()));
    }
    assert_like_plain("aes-256-saslprep", &[Some("1a"), Some("owner")]);
}

#[test]
fn no_password_and_a_wrong_one_are_different_errors() {
    for name in FILES {
        for bytes in both(name) {
            let error = |password| open(&bytes, password).err();
            assert_eq!(error(None), Some(PdfError::PasswordNeeded.into()), "{name}");
            for wrong in ["", "User", "user "] {
                let expected = Some(PdfError::WrongPassword.into());
                assert_eq!(error(Some(wrong)), expected, "{name} {wrong:?}");
            }
        }
    }
    for name in ["aes-128-empty", "aes-256-empty"] {
        for bytes in both(name) {
            let error = open(&bytes, Some("other")).err();
            assert_eq!(error, Some(PdfError::WrongPassword.into()), "{name}");
        }
    }
}

#[test]
fn a_password_for_a_plain_pdf_is_not_used() {
    for bytes in both("plain") {
        assert!(!open(&bytes, Some("user")).unwrap().is_encrypted());
    }
}

#[test]
fn an_error_does_not_tell_the_password() {
    let bytes = read("encrypted/aes-128.pdf");
    let error = open(&bytes, Some("hunter2")).err().unwrap();
    assert_eq!(error, PdfError::WrongPassword.into());
    assert!(!format!("{error} {error:?}").contains("hunter2"));
}

#[test]
fn an_encrypted_pdf_is_not_signed_yet() {
    let expected = |what: &str| {
        let error = PdfError::UnsupportedEncryption(what.to_owned());
        Some(Error::Pdf(error))
    };
    for bytes in both("aes-128-empty") {
        let pending = pending(&bytes, "signer-rsa", RSA_SHA256, &Options::default());
        assert_eq!(pending.err(), expected("signing"));
        let document = Document::open(&bytes).unwrap();
        let rng = &mut FixedRng(1);
        let stamp = document.document_time_stamp(DigestAlgorithm::Sha256, 9000, rng);
        assert_eq!(stamp.err(), expected("signing"));
        let name = document.signature_fields()[1].name();
        let request =
            document.signature_time_stamp_request(name, DigestAlgorithm::Sha256, None, rng);
        assert_eq!(request.err(), expected("signing"));
    }
}

#[test]
fn the_strings_of_the_encryption_dictionary_are_in_clear() {
    let encrypted = Encrypted::new("rc4-128");
    let signature = encrypted.dictionary.replace(">>", "/Reason (In clear) >>");
    let field = "<< /FT /Sig /T (First) /V 23 0 R >>";
    let bytes = encrypted.with_objects(&[(17, field), (23, &signature)]);
    let document = open(&bytes, Some("user")).unwrap();
    let signature = document.signature_fields()[0].signature().unwrap();
    assert_eq!(signature.reason(), Some("In clear"));
}
