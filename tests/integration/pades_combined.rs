//! Stamps, encryption, earlier signatures and time stamps, together.

use crate::common;

use common::encrypted::{CIPHERS, two_pages};
use common::pades::{RSA_SHA256, SIGNING_TIME, complete};
use common::{FixedRng, SeededRng, assert_golden, read};
use rades::DigestAlgorithm::Sha256;
use rades::pades::{
    CertificationLevel, Document, Options, PdfError, PendingSignature, Place, Rect, SignatureKind,
    Stamp,
};
use rades::{Error, SignatureAlgorithm, SigningTime};

const ECDSA: SignatureAlgorithm = SignatureAlgorithm::Ecdsa(Sha256);
const RESERVED: usize = 4096;
const LINES: [&str; 2] = ["Firmado por: Test Signer", "Fecha: 21/10/2026"];

/// The stamps of a later signature go below those of an earlier one: DSS warns of annotations that overlap.
fn stamp(pages: &[usize], later: bool) -> Stamp {
    let bottom = if later { 20.0 } else { 100.0 };
    let place = |page: &usize| Place::new(*page, Rect::new(20.0, bottom, 180.0, bottom + 60.0));
    let places: Vec<Place> = pages.iter().map(place).collect();
    Stamp::new(places)
        .text(LINES.join("\n"))
        .rubric(read("jpeg/rgb.jpg"))
}

fn visible(pages: &[usize], later: bool) -> Options {
    Options::default().stamp(stamp(pages, later))
}

/// An empty password opens a PDF that is not encrypted.
fn open<'a>(pdf: &'a [u8], password: &str) -> Document<'a> {
    Document::open_with_password(pdf, password).unwrap()
}

fn pending_as(
    pdf: &[u8],
    password: &str,
    (signer, algorithm): (&str, SignatureAlgorithm),
    options: &Options,
) -> Result<PendingSignature, Error> {
    let time = SigningTime::from_unix_seconds(SIGNING_TIME).unwrap();
    let certificate = common::certificate(signer);
    let rng = &mut SeededRng::new(1);
    open(pdf, password).sign(&certificate, algorithm, time, options, rng)
}

fn sign_as(
    pdf: &[u8],
    password: &str,
    signer: (&str, SignatureAlgorithm),
    options: &Options,
) -> Vec<u8> {
    let pending = pending_as(pdf, password, signer, options).unwrap();
    complete(pending, signer.0, signer.1)
}

const FIRST: (&str, SignatureAlgorithm) = ("signer-rsa", RSA_SHA256);
const SECOND: (&str, SignatureAlgorithm) = ("signer-ecdsa", ECDSA);

/// The PDF with a document time stamp, answered by `tests/tsa/<name>.tsr`.
fn time_stamped(pdf: &[u8], password: &str, name: &str) -> Vec<u8> {
    let rng = &mut SeededRng::new(2);
    let document = open(pdf, password);
    let pending = document.document_time_stamp(Sha256, RESERVED, rng).unwrap();
    let token = common::tsa::token(name, pending.request());
    pending.complete(&token).unwrap()
}

fn count(bytes: &[u8], text: &[u8]) -> usize {
    bytes.windows(text.len()).filter(|w| *w == text).count()
}

/// What each signature of a PDF is, with the bytes that it covers and its CMS.
fn signatures(pdf: &[u8], password: &str) -> Vec<(String, SignatureKind, Vec<u8>, Vec<u8>)> {
    let document = open(pdf, password);
    let fields = document.signature_fields().iter();
    let signed = fields.filter_map(|field| Some((field, field.signature()?)));
    signed
        .map(|(field, signature)| {
            let ranges = signature.byte_range().unwrap();
            let covered = ranges
                .iter()
                .flat_map(|range| pdf[range.clone()].iter().copied());
            let covered = covered.collect();
            let contents = signature.contents().to_vec();
            (field.name().to_owned(), signature.kind(), covered, contents)
        })
        .collect()
}

#[test]
fn nothing_of_a_stamp_or_its_copies_is_in_clear_whatever_the_cipher() {
    let rubric = read("jpeg/rgb.jpg");
    for name in CIPHERS {
        let pdf = two_pages(name);
        let signed = sign_as(&pdf, "user", FIRST, &visible(&[0, 1], false));
        assert!(signed.starts_with(&pdf), "{name}");
        let added = &signed[pdf.len()..];
        assert_eq!(count(added, b"/Subtype /Stamp"), 1, "{name}");
        assert_eq!(count(added, b"/Subtype /Form"), 2, "{name}");
        assert_eq!(count(added, b"/Subtype /Image"), 1, "{name}");
        for text in [LINES[0], LINES[1], "Firmado", " Tj", "/Im Do", "rades-"] {
            assert_eq!(count(added, text.as_bytes()), 0, "{name}: {text}");
            let hex = common::hex(text.as_bytes());
            assert_eq!(count(added, hex.as_bytes()), 0, "{name}: {text}");
        }
        // The last chunk may be shorter, and tell nothing.
        for part in rubric.chunks_exact(8) {
            assert_eq!(count(added, part), 0, "{name}");
        }
        for password in ["user", "owner"] {
            assert_eq!(signatures(&signed, password).len(), 1, "{name}");
        }
        assert_golden(&format!("pades-copies/encrypted-stamp-{name}.pdf"), &signed);
    }
}

#[test]
fn a_tampered_encrypted_appearance_matches_its_golden_vector() {
    let mut signed = read("pades-copies/encrypted-stamp-aes-128.pdf");
    let form = common::pades::last(&signed, b"/Subtype /Form");
    let stream = signed[form..].windows(8).position(|w| w == b"\nstream\n");
    // After the IV and the first block, where the drawing is.
    signed[form + stream.unwrap() + 8 + 40] ^= 1;
    let golden = "pades-copies/encrypted-stamp-aes-128-tampered-appearance.pdf";
    assert_golden(golden, &signed);
}

#[test]
fn a_stamp_with_copies_on_an_encrypted_pdf_takes_a_signature_time_stamp() {
    for name in ["aes-128", "aes-256"] {
        let options = visible(&[0, 1], false).time_stamp_allowance(RESERVED);
        let signed = sign_as(&two_pages(name), "user", FIRST, &options);
        let document = open(&signed, "user");
        let rng = &mut FixedRng(0x91);
        let request = document.signature_time_stamp_request("Signature1", Sha256, None, rng);
        let tsr = format!("bt-pades-encrypted-stamp-{name}");
        let token = common::tsa::token(&tsr, &request.unwrap());
        let stamped = document.add_signature_time_stamp("Signature1", &token);
        let stamped = stamped.unwrap();
        let covered = |pdf| signatures(pdf, "owner")[0].2.clone();
        assert_eq!(covered(&stamped), covered(&signed), "{name}");
        let golden = format!("pades-copies/bt-encrypted-stamp-{name}.pdf");
        assert_golden(&golden, &stamped);
    }
}

/// A signature over `first`, which is signed, and a document time stamp after it: every earlier
/// byte and signature stays.
#[track_caller]
fn assert_sequence(name: &str, first: &[u8], second: &[u8], password: &str) {
    assert!(second.starts_with(first), "{name}");
    let stamped = time_stamped(second, password, name);
    assert!(stamped.starts_with(second), "{name}");
    let [before, between, after] = [first, second, &stamped].map(|pdf| signatures(pdf, password));
    assert_eq!([before.len(), between.len(), after.len()], [1, 2, 3]);
    for earlier in [&before, &between] {
        for signature in earlier {
            assert!(after.contains(signature), "{name}: {}", signature.0);
        }
    }
    let kinds = after
        .iter()
        .filter(|s| s.1 == SignatureKind::DocumentTimeStamp);
    assert_eq!(kinds.count(), 1, "{name}");
    let level = |pdf| open(pdf, password).certification();
    assert_eq!(level(&stamped), level(first), "{name}");
    assert_golden(&format!("pades-copies/{name}.pdf"), &stamped);
}

#[test]
fn a_visible_signature_and_a_time_stamp_over_a_signed_pdf_keep_the_earlier_ones() {
    let golden = |name: &str| read(&format!("pades-copies/{name}.pdf"));
    let second = golden("new-field-then-existing-field");
    let name = "bt-doc-signed-then-copies";
    assert_sequence(name, &golden("new-field"), &second, "");

    let certified = golden("certified-2");
    let options = Options::default()
        .stamp(Stamp::new([]).text(LINES[0]))
        .field("Approval");
    // In the box of the field, which the stamps of the first signature leave free.
    let second = sign_as(&certified, "", SECOND, &options);
    assert_golden("pades-copies/certified-2-then-stamp.pdf", &second);
    let name = "bt-doc-certified-2-then-stamp";
    assert_sequence(name, &certified, &second, "");

    let second = golden("certified-3-then-copies");
    let name = "bt-doc-certified-3-then-copies";
    assert_sequence(name, &golden("certified-3"), &second, "");
}

#[test]
fn the_same_sequences_hold_on_encrypted_pdfs() {
    for cipher in ["aes-128", "aes-256"] {
        let pdf = two_pages(cipher);
        for (earlier, level, pages) in [
            ("signed-then-copies", None, &[0, 1][..]),
            (
                "certified-2-then-stamp",
                Some(CertificationLevel::FormFilling),
                &[0],
            ),
            (
                "certified-3-then-copies",
                Some(CertificationLevel::Annotations),
                &[0, 1],
            ),
        ] {
            let options = visible(&[0, 1], false);
            let options = match level {
                Some(level) => options.certify(level),
                None => options,
            };
            let first = sign_as(&pdf, "owner", FIRST, &options);
            let second = sign_as(&first, "user", SECOND, &visible(pages, true));
            let name = format!("bt-doc-encrypted-{cipher}-{earlier}");
            assert_sequence(&name, &first, &second, "user");
            if level == Some(CertificationLevel::FormFilling) {
                let copies = pending_as(&first, "owner", SECOND, &visible(&[0, 1], true));
                let refused = Error::from(PdfError::AnnotationsForbidden);
                assert_eq!(copies.err(), Some(refused), "{cipher}");
            }
        }
    }
}

/// The files for a person to open, whose user password is empty: the owner's is `owner`.
#[test]
fn a_stamp_on_a_pdf_with_an_empty_user_password_matches_its_golden_vector() {
    for name in CIPHERS {
        let pdf = two_pages(&format!("open-{name}"));
        let signed = sign_as(&pdf, "", FIRST, &visible(&[0, 1], false));
        for password in ["", "owner"] {
            assert_eq!(signatures(&signed, password).len(), 1, "{name}");
        }
        assert_golden(&format!("pades-copies/open-stamp-{name}.pdf"), &signed);
    }
}

#[test]
fn both_time_stamps_on_a_pdf_with_an_empty_user_password_match_their_golden_vectors() {
    let pdf = two_pages("open-aes-128");
    let options = visible(&[0, 1], false).time_stamp_allowance(RESERVED);
    let signed = sign_as(&pdf, "", FIRST, &options);
    let document = open(&signed, "");
    let request =
        document.signature_time_stamp_request("Signature1", Sha256, None, &mut FixedRng(0x91));
    let token = common::tsa::token("bt-pades-open-stamp-aes-128", &request.unwrap());
    let stamped = document
        .add_signature_time_stamp("Signature1", &token)
        .unwrap();
    assert_golden("pades-copies/bt-open-stamp-aes-128.pdf", &stamped);

    let first = sign_as(&pdf, "owner", FIRST, &visible(&[0, 1], false));
    let second = sign_as(&first, "", SECOND, &visible(&[0, 1], true));
    assert_sequence(
        "bt-doc-open-aes-128-signed-then-copies",
        &first,
        &second,
        "",
    );
}
