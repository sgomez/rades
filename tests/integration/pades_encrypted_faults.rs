//! Which encryption dictionaries rades accepts, the error of each other one, and hostile files.

use crate::common;

use common::encrypted::{CIPHERS, Encrypted, FILES, both, two_pages};
use common::mutation::{changes, exercise, mutate};
use common::pdf::PdfBuilder;
use common::{read, replace};
use proptest::prelude::*;
use rades::Error;
use rades::pades::{Document, PdfError};

fn error(bytes: &[u8]) -> Option<PdfError> {
    match Document::open_with_password(bytes, "user") {
        Err(Error::Pdf(error)) => Some(error),
        Err(error) => panic!("not a pdf error: {error}"),
        Ok(_) => None,
    }
}

fn unsupported(what: &str) -> PdfError {
    PdfError::UnsupportedEncryption(what.to_owned())
}

#[test]
fn an_unsupported_encryption_is_refused_by_name() {
    for (file, from, to, expected) in [
        (
            "rc4-128",
            "/Standard",
            "/Adobe.PubSec",
            "security handler Adobe.PubSec",
        ),
        ("rc4-128", "/V 2", "/V 0", "/V 0"),
        ("rc4-128", "/V 2", "", "/V 0"),
        ("rc4-128", "/V 2", "/V 3", "/V 3"),
        ("rc4-128", "/R 3", "/R 2", "/V 2 with /R 2"),
        ("aes-256", "/R 6", "/R 5", "/V 5 with /R 5"),
        ("aes-256", "/V 5", "/V 4", "/V 4 with /R 6"),
        ("aes-256", "/AESV3", "/AESV2", "crypt filter method AESV2"),
        ("aes-256", "/AESV3", "/V2", "crypt filter method V2"),
        ("aes-128", "/AESV2", "/AESV3", "crypt filter method AESV3"),
        ("aes-128", "/AESV2", "/None", "crypt filter method None"),
        ("aes-128", "/CFM /AESV2", "", "crypt filter method None"),
        (
            "aes-128",
            "/StrF /StdCF",
            "/StrF /Other /CF << /StdCF << /CFM /AESV2 >> /Other << /CFM /V2 /Length 5 >> >>",
            "crypt filters with keys of different lengths",
        ),
    ] {
        let encrypted = Encrypted::new(file);
        let bytes = if to.contains("/CF") && from.starts_with("/StrF") {
            let dictionary = encrypted.dictionary.split("/CF <<").next().unwrap();
            let dictionary = format!("{dictionary} /StmF /StdCF {to} >>");
            encrypted.with_objects(&[(23, &dictionary)])
        } else {
            encrypted.with_entry(from, to)
        };
        assert_eq!(error(&bytes), Some(unsupported(expected)), "{from} {to}");
    }
}

#[test]
fn each_fault_of_the_encryption_dictionary_has_its_error() {
    use PdfError::{InvalidEntry, MissingEntry};
    for (file, from, to, expected) in [
        ("rc4-128", "/Filter /Standard", "", MissingEntry("/Filter")),
        ("rc4-128", "/Standard", "1", InvalidEntry("/Filter")),
        ("rc4-128", "/V 2", "/V /A", InvalidEntry("/V")),
        ("rc4-128", "/R 3", "", MissingEntry("/R")),
        ("rc4-128", "/R 3", "/R null", MissingEntry("/R")),
        (
            "rc4-128",
            "/Length 128",
            "/Length 32",
            InvalidEntry("/Length"),
        ),
        (
            "rc4-128",
            "/Length 128",
            "/Length 41",
            InvalidEntry("/Length"),
        ),
        (
            "rc4-128",
            "/Length 128",
            "/Length 136",
            InvalidEntry("/Length"),
        ),
        (
            "v4-rc4-64",
            "/Length 8",
            "/Length 4",
            InvalidEntry("/Length"),
        ),
        (
            "v4-rc4-64",
            "/Length 8",
            "/Length 17",
            InvalidEntry("/Length"),
        ),
        (
            "v4-rc4-64",
            "/Length 8",
            "/Length 41",
            InvalidEntry("/Length"),
        ),
        ("rc4-128", "/P -4", "", MissingEntry("/P")),
        ("rc4-128", "/P -4", "/P 4294967296", InvalidEntry("/P")),
        ("rc4-128", "/P -4", "/P -2147483649", InvalidEntry("/P")),
        ("rc4-128", "/O <", "/O <> /X <", InvalidEntry("/O")),
        ("rc4-128", "/O <", "/X <", MissingEntry("/O")),
        ("rc4-128", "/U <", "/U <> /X <", InvalidEntry("/U")),
        ("rc4-128", "/U <", "/X <", MissingEntry("/U")),
        (
            "rc4-128",
            "/R 3",
            "/R 3 /R 3",
            PdfError::RepeatedKey("/R".to_owned()),
        ),
        ("aes-128", "/CF <<", "/X <<", InvalidEntry("/CF")),
        (
            "aes-128",
            "/StmF /StdCF",
            "/StmF /Other",
            InvalidEntry("/CF"),
        ),
        ("aes-128", "/StmF /StdCF", "/StmF 1", InvalidEntry("/StmF")),
        ("aes-128", "/StrF /StdCF", "/StrF 1", InvalidEntry("/StrF")),
        ("aes-128", "/AESV2", "1", InvalidEntry("/CFM")),
        (
            "aes-128-clear-metadata",
            "/EncryptMetadata false",
            "/EncryptMetadata 0",
            InvalidEntry("/EncryptMetadata"),
        ),
    ] {
        let bytes = Encrypted::new(file).with_entry(from, to);
        assert_eq!(error(&bytes), Some(expected), "{from} {to}");
    }
}

#[test]
fn each_fault_of_revision_6_has_its_error() {
    let cut = format!("<{}>", "00".repeat(47));
    for (entry, short) in [
        ("/O", &*cut),
        ("/U", &cut),
        ("/OE", "<00>"),
        ("/UE", "<00>"),
        ("/Perms", "<00>"),
    ] {
        let encrypted = Encrypted::new("aes-256");
        let from = format!("{entry} <");
        let missing = encrypted.with_entry(&from, "/X <");
        assert_eq!(error(&missing), Some(PdfError::MissingEntry(entry)));
        let invalid = encrypted.with_entry(&from, &format!("{entry} {short} /X <"));
        assert_eq!(error(&invalid), Some(PdfError::InvalidEntry(entry)));
    }
}

#[test]
fn permissions_that_perms_does_not_repeat_are_an_error() {
    let encrypted = Encrypted::new("aes-256");
    for (from, to) in [
        ("/P -4", "/P -8"),
        ("/Perms <", "/Perms <00000000000000000000000000000000> /X <"),
    ] {
        let expected = Some(PdfError::InvalidEntry("/Perms"));
        assert_eq!(error(&encrypted.with_entry(from, to)), expected, "{to}");
    }
}

#[test]
fn hashes_padded_with_zeros_open_with_either_password() {
    let zeros = "00".repeat(79);
    let encrypted = Encrypted::new("aes-256");
    let mut padded = encrypted.dictionary.clone();
    for next in [">\n/UE", ">\n/OE"] {
        assert_eq!(padded.matches(next).count(), 1);
        padded = padded.replace(next, &format!("{zeros}{next}"));
    }
    let padded = encrypted.with_objects(&[(23, &padded)]);
    for password in ["user", "owner"] {
        let opened = Document::open_with_password(&padded, password);
        assert_eq!(opened.err(), None, "{password}");
    }
}

#[test]
fn harmless_departures_open() {
    for (file, from, to) in [
        ("rc4-128", "/P -4", "/P 4294967292"),
        ("rc4-128", ">\n/U", "0000>\n/U"),
        ("v4-rc4-64", "/Length 8", "/Length 64"),
        ("rc4-40", "/Length 40", "/Length 128"),
        ("aes-128", "/AESV2\n/Length 128", "/AESV2"),
        ("aes-256", "/AESV3\n/Length 256", "/AESV3\n/Length 32"),
        ("aes-256", "/R 6\n/Length 256", "/R 6"),
        ("aes-256", "/P -4", "/P 4294967292"),
    ] {
        let bytes = Encrypted::new(file).with_entry(from, to);
        assert_eq!(error(&bytes), None, "{from} {to}");
    }
}

#[test]
fn each_fault_of_the_trailer_has_its_error() {
    let invalid = |entry| Some(PdfError::InvalidEntry(entry));
    let encrypted = Encrypted::new("rc4-128");
    for (from, to, expected) in [
        ("/Encrypt 23 0 R", "", invalid("/Encrypt")),
        ("/Encrypt 23 0 R", "/Encrypt 22 0 R", invalid("/Encrypt")),
        ("/ID [", "/ID [1 ", invalid("/ID")),
        ("/ID [", "/ID 1 /X [", invalid("/ID")),
        ("/ID [", "/X [", Some(PdfError::WrongPassword)),
    ] {
        assert_eq!(error(&encrypted.with_trailer(from, to)), expected, "{to}");
    }
    let hybrid = PdfBuilder::new("1.7").object(1, "<< /Type /Catalog >>");
    let at = hybrid.len();
    let hidden = "/Type /XRef /Size 0 /W [1 1 1] /Index [] /Encrypt << >>";
    let hybrid = hybrid.stream(2, hidden, b"");
    let hybrid = hybrid.table(&format!("/Root 1 0 R /XRefStm {at}"));
    assert_eq!(error(&hybrid.build()), invalid("/Encrypt"));
    for encrypt in ["9 0 R", "1", "[]"] {
        let pdf = PdfBuilder::new("1.7").object(1, "<< /Type /Catalog >>");
        let pdf = pdf.table(&format!("/Root 1 0 R /Encrypt {encrypt}"));
        assert_eq!(error(&pdf.build()), invalid("/Encrypt"), "{encrypt}");
    }
}

#[test]
fn a_null_encryption_is_none() {
    for encrypt in ["null", "8 0 R"] {
        let pdf = PdfBuilder::new("1.7")
            .object(1, "<< /Type /Catalog >>")
            .object(8, "null")
            .table(&format!("/Root 1 0 R /Encrypt {encrypt}"))
            .build();
        assert!(!Document::open(&pdf).unwrap().is_encrypted(), "{encrypt}");
    }
}

/// The file with object streams, with the data of the only one no longer what its cipher gave.
fn damaged_container(file: &str) -> Vec<u8> {
    let mut bytes = read(&format!("encrypted/{file}-streams.pdf"));
    let position = |from: usize, text: &[u8]| {
        let found = bytes[from..].windows(text.len()).position(|w| w == text);
        from + found.unwrap()
    };
    let end = position(position(0, b"/ObjStm"), b"endstream");
    bytes[end - 3] ^= 1;
    bytes
}

#[test]
fn what_cannot_be_decrypted_is_an_error() {
    for file in ["aes-128", "aes-256"] {
        let encrypted = Encrypted::new(file);
        for length in [1, 16, 40] {
            let field = format!("<< /FT /Sig /T <{}> >>", "00".repeat(length));
            let expected = Some(PdfError::DamagedEncryption { object: 17 });
            let bytes = encrypted.with_objects(&[(17, &field)]);
            assert_eq!(error(&bytes), expected, "{file} {length}");
        }
        let damaged = error(&damaged_container(file));
        assert!(
            matches!(damaged, Some(PdfError::DamagedEncryption { .. })),
            "{file} {damaged:?}"
        );
    }
}

#[test]
fn an_object_stream_with_a_crypt_filter_is_not_supported() {
    for file in ["rc4-128", "aes-128"] {
        // Such a stream is not encrypted as the others, so its data may not be decrypted first.
        let bytes = damaged_container(file);
        let from = b"/N 9\n/Filter /FlateDecode";
        let bytes = replace(&bytes, from, b"/N 9\n/Filter [/Crypt]    ");
        let expected = PdfError::UnsupportedFilter("Crypt".to_owned());
        assert_eq!(error(&bytes), Some(expected), "{file}");
    }
}

#[test]
fn many_short_strings_are_not_decrypted_without_limit() {
    let field = |count: usize| format!("<< /FT /Sig /T (A) /X [{}] >>", "(a)".repeat(count));
    let encrypted = Encrypted::new("rc4-128");
    let opens = encrypted.with_objects(&[(17, &field(10_000))]);
    assert_eq!(error(&opens), None);
    let expected = PdfError::Limit("the bytes read from objects");
    let exceeds = encrypted.with_objects(&[(17, &field(1 << 18))]);
    assert_eq!(error(&exceeds), Some(expected));
}

fn samples() -> Vec<Vec<u8>> {
    let mut samples: Vec<_> = FILES.iter().flat_map(|name| both(name)).collect();
    for name in CIPHERS {
        samples.push(two_pages(name));
        samples.push(read(&format!("pades-copies/encrypted-stamp-{name}.pdf")));
    }
    for cipher in ["aes-128", "aes-256"] {
        let name = format!("bt-doc-encrypted-{cipher}-certified-3-then-copies");
        samples.push(read(&format!("pades-copies/{name}.pdf")));
    }
    samples
}

#[test]
fn the_samples_open_before_they_are_changed() {
    for sample in samples() {
        exercise(&Document::open_with_password(&sample, "user").unwrap());
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(3_000))]

    #[test]
    fn a_mutated_encrypted_pdf_never_panics(
        sample in prop::sample::select(samples()),
        changes in changes(),
    ) {
        let mut bytes = sample;
        mutate(&mut bytes, changes);
        for password in ["user", "owner"] {
            if let Ok(document) = Document::open_with_password(&bytes, password) {
                exercise(&document);
            }
        }
    }
}
