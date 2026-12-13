//! Signing encrypted PDFs: the revision is encrypted as the rest of the file.

mod common;

use std::collections::HashSet;

use common::encrypted::{FILES, both};
use common::pades::{RSA_SHA256, SIGNING_TIME, complete};
use common::pdf::one_page;
use common::{SeededRng, assert_golden, read};
use rades::pades::{
    CertificationLevel, Document, Options, PdfError, PendingSignature, Place, Rect,
    SignatureContent, Stamp,
};
use rades::{DigestAlgorithm, Error, SignatureAlgorithm, SigningTime};

const ECDSA: SignatureAlgorithm = SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256);

/// One file for each revision and cipher.
const CIPHERS: [&str; 7] = [
    "rc4-40",
    "rc4-40-r3",
    "rc4-64",
    "rc4-128",
    "v4-rc4-128-clear-metadata",
    "aes-128",
    "aes-256",
];

fn pending_as(
    pdf: &[u8],
    password: &str,
    (signer, algorithm): (&str, SignatureAlgorithm),
    options: &Options,
    rng: &mut SeededRng,
) -> Result<PendingSignature, Error> {
    let time = SigningTime::from_unix_seconds(SIGNING_TIME).unwrap();
    let certificate = common::certificate(signer);
    let document = Document::open_with_password(pdf, password).unwrap();
    document.sign(&certificate, algorithm, time, options, rng)
}

fn sign_by(pdf: &[u8], signer: &str, algorithm: SignatureAlgorithm, options: &Options) -> Vec<u8> {
    let rng = &mut SeededRng::new(1);
    let pending = pending_as(pdf, "owner", (signer, algorithm), options, rng).unwrap();
    complete(pending, signer, algorithm)
}

/// Signs with the owner's password, `signer-rsa` and SHA-256.
fn sign(pdf: &[u8], options: &Options) -> Vec<u8> {
    sign_by(pdf, "signer-rsa", RSA_SHA256, options)
}

fn texts() -> Options {
    Options::default()
        .name("Test Signer")
        .reason("Approval")
        .location("Sevilla")
        .contact_info("sign@example.org")
}

fn find(bytes: &[u8], text: &[u8]) -> Option<usize> {
    bytes.windows(text.len()).position(|w| w == text)
}

fn decoded(hex: &[u8]) -> Vec<u8> {
    let digit = |b: u8| u8::try_from(char::from(b).to_digit(16).unwrap()).unwrap();
    hex.chunks(2)
        .map(|pair| digit(pair[0]) << 4 | digit(pair[1]))
        .collect()
}

/// The objects of the last revision, from `start` to its cross-reference section.
fn objects(signed: &[u8], start: usize) -> &[u8] {
    let added = &signed[start..];
    let xref = find(added, b"\nxref\n").or_else(|| find(added, b"/Type /XRef"));
    &added[..xref.unwrap()]
}

/// The encrypted strings written in hexadecimal, without `/Contents`, and the data of the streams.
fn values(objects: &[u8]) -> Vec<Vec<u8>> {
    let mut values = Vec::new();
    let mut at = 0;
    while at < objects.len() {
        let rest = &objects[at..];
        if rest.starts_with(b"\nstream\n") {
            let before = String::from_utf8_lossy(&objects[..at]).into_owned();
            let (_, length) = before.rsplit_once("/Length ").unwrap();
            let length: usize = length.split(' ').next().unwrap().parse().unwrap();
            values.push(rest[8..8 + length].to_vec());
            at += 8 + length;
        } else if rest.starts_with(b"<<") || rest.starts_with(b">>") {
            at += 2;
        } else if rest.starts_with(b"<") {
            let end = find(rest, b">").unwrap();
            if !objects[..at].ends_with(b"/Contents ") {
                values.push(decoded(&rest[1..end]));
            }
            at += end;
        } else {
            at += 1;
        }
    }
    values
}

#[track_caller]
fn assert_signed(name: &str, pdf: &[u8], signed: &[u8], field: &str) {
    assert!(signed.starts_with(pdf), "{name}");
    for password in ["user", "owner"] {
        let document = Document::open_with_password(signed, password).unwrap();
        assert!(document.is_encrypted());
        let fields = document.signature_fields();
        let found = fields.iter().find(|found| found.name() == field).unwrap();
        let signature = found.signature().unwrap();
        assert!(signature.is_pades_baseline() && !signature.bytes_follow());
        assert_eq!(signature.name(), Some("Test Signer"), "{name}");
        assert_eq!(signature.reason(), Some("Approval"), "{name}");
        assert_eq!(signature.location(), Some("Sevilla"), "{name}");
        assert_eq!(signature.contact_info(), Some("sign@example.org"), "{name}");
        let time = SigningTime::from_unix_seconds(SIGNING_TIME).unwrap();
        assert_eq!(signature.signing_time(), Some(time), "{name}");
        let SignatureContent::Cms(cms) = signature.content() else {
            panic!("{name}: {:?}", signature.content());
        };
        assert_eq!(cms.signers().len(), 1);
    }
}

#[test]
fn every_encrypted_pdf_is_signed_in_a_new_field_and_in_an_existing_one() {
    for name in FILES {
        for pdf in both(&format!("unsigned-{name}")) {
            assert_signed(name, &pdf, &sign(&pdf, &texts()), "Signature1");
            let signed = sign(&pdf, &texts().field("Approval"));
            assert_signed(name, &pdf, &signed, "Approval");
        }
    }
}

#[test]
fn every_encrypted_pdf_is_certified() {
    for name in FILES {
        for pdf in both(&format!("unsigned-{name}")) {
            let signed = sign(&pdf, &texts().certify(CertificationLevel::FormFilling));
            assert_signed(name, &pdf, &signed, "Signature1");
            let document = Document::open_with_password(&signed, "user").unwrap();
            let level = document.certification();
            assert_eq!(level, Some(CertificationLevel::FormFilling), "{name}");
        }
    }
}

#[test]
fn no_text_is_in_clear_but_the_contents_of_the_signature_is() {
    let place = Place::new(0, Rect::new(20.0, 20.0, 120.0, 60.0));
    let rubric = read("jpeg/gray.jpg");
    let stamp = Stamp::new([place]).text("Seen").rubric(rubric.clone());
    for name in CIPHERS {
        for pdf in both(&format!("unsigned-{name}")) {
            for (options, rewritten) in [
                (texts().stamp(stamp.clone()), "Signature1"),
                (texts().field("Approval"), "Approval"),
            ] {
                let signed = sign(&pdf, &options);
                let added = objects(&signed, pdf.len());
                for text in [
                    "Test Signer",
                    "Approval",
                    "Sevilla",
                    "sign@example.org",
                    "D:2026",
                    "Seen",
                    "/F 12 Tf",
                    rewritten,
                ] {
                    assert_eq!(find(added, text.as_bytes()), None, "{name}: {text}");
                    let hex = common::hex(text.as_bytes());
                    assert_eq!(find(added, hex.as_bytes()), None, "{name}: {text}");
                }
                assert_eq!(find(added, &rubric[..20]), None, "{name}");
                // The start of a `ContentInfo` with `id-signedData`.
                let contents = find(added, b"/Contents <3082").unwrap();
                assert!(find(&added[contents..], b"06092a864886f70d010702a082").unwrap() < 30);
            }
        }
    }
}

/// The value of `key` as it is written in the last trailer, or in the last cross-reference stream.
fn last_entry(pdf: &[u8], key: &str, end: &str) -> String {
    let text: String = pdf.iter().map(|b| char::from(*b)).collect();
    let value = text.rsplit_once(&format!("{key} ")).unwrap().1;
    value.split_once(end).unwrap().0.trim().to_ascii_lowercase()
}

#[test]
fn the_encryption_and_the_first_half_of_the_id_do_not_change() {
    for name in CIPHERS {
        for pdf in both(&format!("unsigned-{name}")) {
            let signed = sign(&pdf, &texts().certify(CertificationLevel::Annotations));
            let id = |pdf| last_entry(pdf, "/ID", ">").replace(' ', "");
            assert_eq!(id(&signed), id(&pdf), "{name}");
            let encryption = |pdf| last_entry(pdf, "/Encrypt", " R");
            assert_eq!(encryption(&signed), encryption(&pdf), "{name}");
            let number = encryption(&pdf).replace(" 0", " 0 obj");
            let added = objects(&signed, pdf.len());
            assert_eq!(find(added, format!("\n{number}\n").as_bytes()), None);
        }
    }
}

#[test]
fn every_aes_value_of_a_revision_has_an_iv_of_its_own() {
    let place = Place::new(0, Rect::new(20.0, 20.0, 120.0, 60.0));
    let stamp = Stamp::new([place])
        .text("Seen")
        .rubric(read("jpeg/gray.jpg"));
    for name in ["aes-128", "aes-256"] {
        for pdf in both(&format!("unsigned-{name}")) {
            let signed = sign(&pdf, &texts().stamp(stamp.clone()));
            let values = values(objects(&signed, pdf.len()));
            // The five entries of the signature, the name of the field, the appearance and the rubric.
            assert_eq!(values.len(), 8, "{name}");
            for value in &values {
                assert!(value.len() >= 32 && value.len() % 16 == 0, "{name}");
            }
            let ivs: HashSet<&[u8]> = values.iter().map(|value| &value[..16]).collect();
            assert_eq!(ivs.len(), values.len(), "{name}");
        }
    }
}

#[test]
fn the_same_rng_gives_the_same_pdf_and_a_plain_one_draws_nothing() {
    let with_seed = |pdf: &[u8], seed| {
        let signer = ("signer-rsa", RSA_SHA256);
        let rng = &mut SeededRng::new(seed);
        let pending = pending_as(pdf, "owner", signer, &texts(), rng).unwrap();
        complete(pending, signer.0, signer.1)
    };
    for name in CIPHERS {
        let [pdf, _] = both(&format!("unsigned-{name}"));
        assert_eq!(with_seed(&pdf, 7), with_seed(&pdf, 7), "{name}");
        let drawn = with_seed(&pdf, 7) != with_seed(&pdf, 8);
        assert_eq!(drawn, name.starts_with("aes"), "{name}");
    }
    let plain = one_page("", &[]).build();
    let rng = &mut SeededRng::new(1);
    pending_as(&plain, "", ("signer-rsa", RSA_SHA256), &texts(), rng).unwrap();
    assert!(rng.is_untouched());
}

#[test]
fn only_the_owner_signs() {
    for name in FILES {
        for pdf in both(&format!("unsigned-{name}")) {
            for options in [
                texts(),
                texts().field("Approval"),
                texts().certify(CertificationLevel::NoChanges),
            ] {
                let signer = ("signer-rsa", RSA_SHA256);
                let rng = &mut SeededRng::new(1);
                let refused = pending_as(&pdf, "user", signer, &options, rng).err();
                assert_eq!(refused, Some(PdfError::OperationNotPermitted.into()));
                assert!(rng.is_untouched());
            }
        }
    }
}

#[test]
fn an_earlier_signature_stays_as_it_was() {
    for name in CIPHERS {
        for pdf in both(&format!("unsigned-{name}")) {
            let first = sign(&pdf, &texts());
            let options = texts().field("Approval");
            let second = sign_by(&first, "signer-ecdsa", ECDSA, &options);
            assert_signed(name, &first, &second, "Approval");
            let before = Document::open_with_password(&first, "user").unwrap();
            let after = Document::open_with_password(&second, "user").unwrap();
            let signature = |document: &Document<'_>| {
                let fields = document.signature_fields().iter();
                let signature = fields.filter(|f| f.name() == "Signature1");
                let signature = signature.filter_map(|f| f.signature()).next().unwrap();
                (
                    signature.contents().to_vec(),
                    signature.byte_range().unwrap().to_vec(),
                    signature.reason().map(str::to_owned),
                )
            };
            assert_eq!(signature(&before), signature(&after), "{name}");
        }
    }
}

#[test]
fn a_revision_that_would_change_the_encryption_is_refused() {
    let encrypted = common::encrypted::Encrypted::new("aes-128");
    let form = encrypted.dictionary.replace(">>\n>>", ">>\n/Fields [] >>");
    assert_ne!(form, encrypted.dictionary);
    let text = String::from_utf8_lossy(&encrypted.bytes).into_owned();
    let (before, _) = text.split_once("\n/Type /Catalog").unwrap();
    let before = before.rsplit_once(" 0 obj").unwrap().0;
    let root = before.rsplit_once('\n').unwrap().1.parse().unwrap();
    let pages = text.split_once("/Pages ").unwrap().1;
    let pages = pages.split_once('\n').unwrap().0;
    let catalog = format!("<< /Type /Catalog /Pages {pages} /AcroForm 23 0 R >>");
    let pdf = encrypted.with_objects(&[(root, &catalog), (23, &form)]);

    let rng = &mut SeededRng::new(1);
    let signer = ("signer-rsa", RSA_SHA256);
    let refused = pending_as(&pdf, "owner", signer, &texts(), rng).err();
    assert_eq!(refused, Some(PdfError::InvalidEntry("/Encrypt").into()));
}

#[test]
fn every_encrypted_pdf_matches_its_golden_vector() {
    // PDFBox, under DSS, reads RC4 of revision 4 only with keys of 128 bits.
    for name in FILES.into_iter().filter(|name| *name != "v4-rc4-64") {
        let [pdf, streams] = both(&format!("unsigned-{name}"));
        let signed = sign(&pdf, &texts());
        assert_golden(&format!("pades/bb-encrypted-{name}.pdf"), &signed);
        if !CIPHERS.contains(&name) {
            continue;
        }
        let signed = sign(&streams, &texts());
        assert_golden(&format!("pades/bb-encrypted-{name}-streams.pdf"), &signed);
        let options = Options::default().field("Approval");
        let certified = sign(&pdf, &options.certify(CertificationLevel::FormFilling));
        let golden = format!("pades/certified-encrypted-{name}.pdf");
        assert_golden(&golden, &certified);
        let second = sign_by(&certified, "signer-ecdsa", ECDSA, &texts());
        let golden = format!("pades/certified-encrypted-{name}-then-new-field.pdf");
        assert_golden(&golden, &second);
    }
}

#[test]
fn tampered_copies_match_their_golden_vectors() {
    for name in CIPHERS {
        let [pdf, _] = both(&format!("unsigned-{name}"));
        let mut tampered = sign(&pdf, &texts());
        // The first byte of the text, or that of the IV, which changes the same one.
        let at = common::pades::last(&tampered, b"/Reason <") + "/Reason <".len() + 1;
        tampered[at] = if tampered[at] == b'0' { b'1' } else { b'0' };
        let document = Document::open_with_password(&tampered, "user").unwrap();
        let fields = document.signature_fields();
        let reason = fields[1].signature().unwrap().reason().unwrap();
        assert!(
            reason != "Approval" && reason.ends_with("pproval"),
            "{reason}"
        );
        let golden = format!("pades/bb-encrypted-{name}-tampered-reason.pdf");
        assert_golden(&golden, &tampered);
    }
}
