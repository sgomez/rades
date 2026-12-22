//! Documents in the single-byte encodings that need a table: every operation keeps their bytes.

use crate::common;

use std::time::Duration;

use common::tsa::stamp_xml;
use rades::cades::SignerPath;
use rades::validation::{Context, SubIndication};
use rades::xades::{Canonicalization, CountersignatureForm, Document, EnvelopedForm, Options};
use rades::{DataToSign, DigestAlgorithm, SignatureAlgorithm, SignatureValue, SigningTime};

/// 2026-10-21T15:00:00Z, within the test signers' validity.
const SIGNING_TIME: u64 = 1_792_594_800;
const RSA_SHA256: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);
const ENCODINGS: [&str; 3] = ["latin2", "latin9", "windows1252"];

fn time() -> SigningTime {
    SigningTime::from_unix_seconds(SIGNING_TIME).unwrap()
}

fn sign(data: &DataToSign) -> SignatureValue {
    common::sign_rsa_pkcs1("signer-rsa", data)
}

/// Checks that `after` is `before` with one run of bytes inserted.
fn assert_kept(before: &[u8], after: &[u8], step: &str) {
    let prefix = before.iter().zip(after).take_while(|(a, b)| a == b).count();
    let suffix = before
        .iter()
        .rev()
        .zip(after.iter().rev())
        .take_while(|(a, b)| a == b)
        .count();
    assert!(after.len() > before.len(), "{step}");
    assert!(prefix + suffix >= before.len(), "{step}");
}

fn co_sign(xml: &[u8]) -> Vec<u8> {
    let pending = Document::open(xml)
        .unwrap()
        .co_sign_enveloped(
            EnvelopedForm::Open,
            "text/xml",
            &common::certificate("signer-rsa"),
            RSA_SHA256,
            time(),
            &Options::default(),
        )
        .unwrap();
    let value = sign(&pending.data_to_sign()[0]);
    pending.complete(&[value]).unwrap()
}

fn countersign(xml: &[u8]) -> Vec<u8> {
    let pending = Document::open(xml)
        .unwrap()
        .countersign(
            &[SignerPath::signer(0)],
            CountersignatureForm::Enveloped,
            &common::certificate("signer-rsa"),
            RSA_SHA256,
            time(),
            &Options::default(),
        )
        .unwrap();
    let value = sign(&pending.data_to_sign()[0]);
    pending.complete(&[value]).unwrap()
}

#[test]
fn signing_co_signing_countersigning_and_augmenting_keep_every_byte() {
    for name in ENCODINGS {
        let input = common::read(&format!("xades/document-{name}.xml"));
        let signed = common::read(&format!("xades/enveloped-{name}.xml"));
        assert_kept(&input, &signed, name);
        let co_signed = co_sign(&signed);
        assert_kept(&signed, &co_signed, name);
        let countersigned = countersign(&co_signed);
        assert_kept(&co_signed, &countersigned, name);
        let stamped = stamp_xml(
            &countersigned,
            &SignerPath::signer(0),
            Canonicalization::Exclusive,
            DigestAlgorithm::Sha256,
            &format!("bt-xades-enveloped-{name}"),
        );
        assert_kept(&countersigned, &stamped, name);
        let document = Document::open(&stamped).unwrap();
        assert_eq!(document.signatures().len(), 2, "{name}");
    }
}

/// The sub-indications of each signature but the chain, which is never found.
fn failures(xml: &[u8]) -> Vec<Vec<SubIndication>> {
    let context = Context::new(Duration::from_secs(SIGNING_TIME));
    let report = Document::open(xml).unwrap().validate(&context);
    let signatures = report.signatures().iter();
    signatures
        .map(|signature| {
            let findings = signature.findings().iter();
            findings
                .filter_map(|finding| finding.kind().sub_indication())
                .filter(|&sub| sub != SubIndication::NoCertificateChainFound)
                .collect()
        })
        .collect()
}

#[test]
fn signatures_and_co_signatures_validate_in_each_encoding() {
    for name in ENCODINGS {
        let signed = common::read(&format!("xades/enveloped-{name}.xml"));
        assert_eq!(failures(&signed), [vec![]], "{name}");
        assert_eq!(failures(&co_sign(&signed)), [vec![], vec![]], "{name}");
        let tampered = common::read(&format!("xades/enveloped-{name}-tampered.xml"));
        assert_eq!(
            failures(&tampered),
            [vec![SubIndication::HashFailure]],
            "{name}"
        );
    }
}

#[test]
fn a_character_the_encoding_lacks_is_written_as_a_character_reference() {
    // Each label with a character it has, its byte, and one it lacks.
    let cases: [(&str, char, u8, &str); 3] = [
        ("ISO-8859-2", '\u{141}', 0xA3, "\u{20AC}"),
        ("ISO-8859-15", '\u{20AC}', 0xA4, "\u{141}"),
        ("windows-1252", '\u{201C}', 0x93, "\u{141}"),
    ];
    for (label, held, byte, lacked) in cases {
        let xml = format!("<?xml version=\"1.0\" encoding=\"{label}\"?><r>x</r>");
        let pending = Document::open(xml.as_bytes())
            .unwrap()
            .sign_enveloped(
                EnvelopedForm::Alone,
                &format!("text/xml; note=\"{held}{lacked}\""),
                &common::certificate("signer-rsa"),
                RSA_SHA256,
                time(),
                &Options::default(),
            )
            .unwrap();
        let value = sign(&pending.data_to_sign()[0]);
        let signed = pending.complete(&[value]).unwrap();
        let reference = format!("&#x{:X};", u32::from(lacked.chars().next().unwrap()));
        let written = [b"note=\"", &[byte][..], reference.as_bytes(), b"\""].concat();
        assert!(
            signed.windows(written.len()).any(|w| w == written),
            "{label}"
        );
    }
}
