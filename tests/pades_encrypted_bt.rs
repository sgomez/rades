//! Reaching B-T on an encrypted PDF, by a signature time stamp or by a document time stamp.

mod common;

use common::encrypted::both;
use common::pades::{RSA_SHA256, SIGNING_TIME, complete};
use common::{FixedRng, SeededRng, assert_golden, read};
use rades::DigestAlgorithm::Sha256;
use rades::pades::{Document, Options, PdfError, SignatureContent, SignatureKind};
use rades::{Error, SigningTime};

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
const FIELD: &str = "Signature1";
const RESERVED: usize = 4096;

fn roomy() -> Options {
    Options::default()
        .name("Test Signer")
        .reason("Approval")
        .location("Sevilla")
        .contact_info("sign@example.org")
        .time_stamp_allowance(RESERVED)
}

/// Signs with the owner's password, `signer-rsa` and SHA-256.
fn signed(pdf: &[u8]) -> Vec<u8> {
    let time = SigningTime::from_unix_seconds(SIGNING_TIME).unwrap();
    let certificate = common::certificate("signer-rsa");
    let document = Document::open_with_password(pdf, "owner").unwrap();
    let rng = &mut SeededRng::new(1);
    let pending = document
        .sign(&certificate, RSA_SHA256, time, &roomy(), rng)
        .unwrap();
    complete(pending, "signer-rsa", RSA_SHA256)
}

/// The signature time stamp of `tests/tsa/<tsr>`, added by whoever opens with `password`.
fn signature_stamped(pdf: &[u8], password: &str, tsr: &str) -> Vec<u8> {
    let document = Document::open_with_password(pdf, password).unwrap();
    let request = document
        .signature_time_stamp_request(FIELD, Sha256, None, &mut FixedRng(0x91))
        .unwrap();
    let token = common::tsa::token(tsr, &request);
    document.add_signature_time_stamp(FIELD, &token).unwrap()
}

fn document_pending(
    pdf: &[u8],
    password: &str,
    rng: &mut SeededRng,
) -> Result<rades::pades::PendingDocumentTimeStamp, Error> {
    let document = Document::open_with_password(pdf, password).unwrap();
    document.document_time_stamp(Sha256, RESERVED, rng)
}

fn document_stamped(pdf: &[u8], password: &str, tsr: &str) -> Vec<u8> {
    let pending = document_pending(pdf, password, &mut SeededRng::new(2)).unwrap();
    let token = common::tsa::token(tsr, pending.request());
    pending.complete(&token).unwrap()
}

fn find(bytes: &[u8], text: &[u8]) -> Option<usize> {
    bytes.windows(text.len()).position(|w| w == text)
}

#[test]
fn a_signature_time_stamp_changes_only_the_reserved_space() {
    for name in CIPHERS {
        for (pdf, end) in both(&format!("unsigned-{name}"))
            .into_iter()
            .zip(["", "-streams"])
        {
            let signed = signed(&pdf);
            for password in ["user", "owner"] {
                let tsr = format!("bt-pades-encrypted-{name}{end}");
                let stamped = signature_stamped(&signed, password, &tsr);
                assert_eq!(stamped.len(), signed.len(), "{name}");
                let document = Document::open_with_password(&stamped, password).unwrap();
                let fields = document.signature_fields();
                let field = fields.iter().find(|f| f.name() == FIELD).unwrap();
                let signature = field.signature().unwrap();
                let Ok([before, after]) = signature.byte_range() else {
                    panic!("{name}");
                };
                assert_eq!(stamped[..before.end], signed[..before.end], "{name}");
                assert_eq!(stamped[after.start..], signed[after.start..], "{name}");
                let SignatureContent::Cms(cms) = signature.content() else {
                    panic!("{name}");
                };
                assert_eq!(cms.signers()[0].signature_time_stamps().len(), 1, "{name}");
            }
        }
    }
}

#[test]
fn every_signature_time_stamp_matches_its_golden_vector() {
    for name in CIPHERS {
        let [pdf, _] = both(&format!("unsigned-{name}"));
        let stamped =
            signature_stamped(&signed(&pdf), "user", &format!("bt-pades-encrypted-{name}"));
        assert_golden(&format!("pades/bt-encrypted-{name}.pdf"), &stamped);
    }
}

#[test]
fn a_document_time_stamp_is_encrypted_but_for_its_contents() {
    for name in CIPHERS {
        for (pdf, end) in both(&format!("unsigned-{name}"))
            .into_iter()
            .zip(["", "-streams"])
        {
            let signed = signed(&pdf);
            let stamped =
                document_stamped(&signed, "user", &format!("bt-doc-encrypted-{name}{end}"));
            assert!(stamped.starts_with(&signed), "{name}");
            let added = &stamped[signed.len()..];
            for text in ["Signature2", "DocTimeStamp-"] {
                assert_eq!(find(added, text.as_bytes()), None, "{name}");
                let hex = common::hex(text.as_bytes());
                assert_eq!(find(added, hex.as_bytes()), None, "{name}");
            }
            // The start of a `ContentInfo` with `id-signedData`, as in a signature time stamp token.
            let contents = find(added, b"/Contents <3082").unwrap();
            assert!(find(&added[contents..], b"06092a864886f70d010702a082").unwrap() < 30);
            for password in ["user", "owner"] {
                let document = Document::open_with_password(&stamped, password).unwrap();
                let fields = document.signature_fields();
                let stamp = fields.iter().find(|f| f.name() == "Signature2").unwrap();
                let signature = stamp.signature().unwrap();
                assert_eq!(signature.kind(), SignatureKind::DocumentTimeStamp, "{name}");
                assert!(matches!(
                    signature.content(),
                    SignatureContent::TimeStamp(_)
                ));
            }
        }
    }
}

#[test]
fn every_document_time_stamp_matches_its_golden_vector() {
    for name in CIPHERS {
        let [pdf, _] = both(&format!("unsigned-{name}"));
        let stamped = document_stamped(&signed(&pdf), "owner", &format!("bt-doc-encrypted-{name}"));
        assert_golden(&format!("pades/bt-doc-encrypted-{name}.pdf"), &stamped);
    }
}

#[test]
fn the_same_rng_gives_the_same_document_time_stamp() {
    let [pdf, _] = both("unsigned-aes-128");
    let signed = signed(&pdf);
    let with = |seed| {
        let pending = document_pending(&signed, "owner", &mut SeededRng::new(seed)).unwrap();
        let token = common::tsa::token("bt-doc-encrypted-aes-128", pending.request());
        pending.complete(&token).unwrap()
    };
    assert_eq!(with(2), with(2));
}

fn names(bits: [bool; 3]) -> String {
    let named: String = [(bits[0], '4'), (bits[1], '6'), (bits[2], '9')]
        .iter()
        .filter(|(set, _)| *set)
        .map(|(_, digit)| digit)
        .collect();
    if named.is_empty() {
        "none".to_owned()
    } else {
        named
    }
}

#[test]
fn the_permissions_of_each_revision_and_password_cover_both_time_stamps() {
    for revision in [2_u8, 3, 4, 6] {
        for n in 0..8_u8 {
            let bits = [n & 1 != 0, n & 2 != 0, n & 4 != 0];
            if revision == 2 && bits[2] {
                continue;
            }
            let pdf = read(&format!("permissions/r{revision}-{}.pdf", names(bits)));
            // Bits 4 and 6 for a new field, bit 6 or 9 (not at revision 2) for an existing one.
            let new_field = bits[0] && bits[1];
            let existing = bits[1] || (bits[2] && revision >= 3);
            let label = format!("r{revision} {bits:?}");
            let signed = signed(&pdf);
            for (password, new_field, existing) in
                [("user", new_field, existing), ("owner", true, true)]
            {
                let document = Document::open_with_password(&signed, password).unwrap();
                let rng = &mut SeededRng::new(1);
                let stamp = document.document_time_stamp(Sha256, RESERVED, rng);
                let request =
                    document.signature_time_stamp_request(FIELD, Sha256, None, &mut FixedRng(0x91));
                let refused = Some(Error::from(PdfError::OperationNotPermitted));
                assert_eq!(stamp.err() == refused, !new_field, "{label} {password}");
                assert_eq!(request.err() == refused, !existing, "{label} {password}");
                assert_eq!(rng.is_untouched(), !new_field, "{label} {password}");
            }
        }
    }
}
