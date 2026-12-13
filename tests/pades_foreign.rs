//! Signing over signatures that rades did not make, or cannot decode.

mod common;

use common::assert_golden;
use common::pades::{RSA_SHA256, SIGNING_TIME, sign};
use common::pdf::{one_page, replace};
use rades::SigningTime;
use rades::cades::{self, Content};
use rades::pades::{Document, Options, SignatureContent, SignatureKind};

const SPACE: usize = 4096;
const BYTE_RANGE: &str = "[0 1111111111 2222222222 3333333333]";

enum Contents {
    /// A valid CMS over the covered bytes.
    Cms,
    /// Bytes that are no DER.
    Garbage,
    /// Only zeros.
    Zeros,
}

/// A PDF whose only field `Foreign` holds a signature of that `/SubFilter`, laid out by hand.
fn foreign(sub_filter: &str, contents: &Contents) -> Vec<u8> {
    let empty = "0".repeat(SPACE * 2);
    let signature = format!(
        "<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /{sub_filter} /M (D:20261021120000Z) \
         /ByteRange {BYTE_RANGE} /Contents <{empty}> >>"
    );
    let pdf = one_page(
        "/AcroForm 6 0 R",
        &[
            (
                4,
                "<< /Type /Annot /Subtype /Widget /FT /Sig /T (Foreign) /V 5 0 R /F 132 \
                 /Rect [0 0 0 0] /P 3 0 R >>",
            ),
            (5, &signature),
            (6, "<< /Fields [4 0 R] /SigFlags 3 >>"),
        ],
    )
    .build();
    let found = pdf
        .windows(empty.len() + 2)
        .position(|w| w == format!("<{empty}>").as_bytes());
    let (start, end) = (found.unwrap(), found.unwrap() + empty.len() + 2);
    let range = format!("[0 {start:010} {end:010} {:010}]", pdf.len() - end);
    let pdf = replace(&pdf, BYTE_RANGE, &range);
    let hex = match contents {
        Contents::Cms => {
            let covered = [&pdf[..start], &pdf[end..]].concat();
            let pending = cades::sign(
                Content::Detached(&covered),
                &common::certificate("signer-rsa"),
                RSA_SHA256,
                SigningTime::from_unix_seconds(SIGNING_TIME).unwrap(),
                &cades::Options::default(),
            )
            .unwrap();
            let value = common::sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
            common::hex(&pending.complete(&[value]).unwrap())
        }
        Contents::Garbage => "deadbeef".to_owned(),
        Contents::Zeros => String::new(),
    };
    replace(
        &pdf,
        &format!("<{empty}>"),
        &format!("<{hex:0<width$}>", width = SPACE * 2),
    )
}

const CASES: [(&str, &str); 4] = [
    ("adbe-pkcs7-detached", "adbe.pkcs7.detached"),
    ("adbe-pkcs7-sha1", "adbe.pkcs7.sha1"),
    ("unknown", "Vendor.Custom"),
    ("undecodable", "ETSI.CAdES.detached"),
];

fn case(name: &str) -> Vec<u8> {
    let (_, sub_filter) = CASES.iter().find(|(case, _)| *case == name).unwrap();
    let contents = match name {
        "unknown" | "undecodable" => Contents::Garbage,
        _ => Contents::Cms,
    };
    foreign(sub_filter, &contents)
}

#[test]
fn a_signature_over_each_foreign_sub_filter_keeps_the_earlier_one_as_it_was() {
    for (name, sub_filter) in CASES {
        let earlier = case(name);
        let signed = sign(&earlier, &Options::default());

        assert!(signed.starts_with(&earlier), "{name}");
        let before = Document::open(&earlier).unwrap();
        let after = Document::open(&signed).unwrap();
        let [old, new] = after.signature_fields() else {
            panic!("{name}: two fields expected");
        };
        assert_eq!(old.name(), "Foreign");
        let (kept, was) = (
            old.signature().unwrap(),
            before.signature_fields()[0].signature(),
        );
        assert_eq!(kept.sub_filter(), Some(sub_filter));
        assert_eq!(kept.contents(), was.unwrap().contents());
        assert_eq!(kept.content(), was.unwrap().content());
        assert_eq!(new.name(), "Signature1");
        assert!(new.signature().unwrap().is_pades_baseline(), "{name}");
        assert_golden(&format!("pades/foreign-{name}.pdf"), &signed);
    }
}

#[test]
fn what_cannot_be_decoded_comes_back_raw_with_the_reason() {
    for name in ["unknown", "undecodable"] {
        let signed = sign(&case(name), &Options::default());
        let document = Document::open(&signed).unwrap();
        let signature = document.signature_fields()[0].signature().unwrap();
        assert!(
            matches!(signature.content(), SignatureContent::Raw { reason } if !reason.is_empty()),
            "{name}"
        );
    }
    let bytes = case("unknown");
    let unknown = Document::open(&bytes).unwrap();
    let kind = unknown.signature_fields()[0].signature().unwrap().kind();
    assert_eq!(kind, SignatureKind::Unknown);
}

#[test]
fn an_unfilled_signature_does_not_stop_the_document_from_being_signed() {
    let earlier = foreign("ETSI.CAdES.detached", &Contents::Zeros);
    let document = Document::open(&earlier).unwrap();
    let content = document.signature_fields()[0]
        .signature()
        .unwrap()
        .content();
    assert_eq!(content, &SignatureContent::Unfilled);

    let signed = sign(&earlier, &Options::default());

    assert!(signed.starts_with(&earlier));
    assert_eq!(Document::open(&signed).unwrap().signature_fields().len(), 2);
}

#[test]
fn tampered_copies_match_their_golden_vectors() {
    for name in ["adbe-pkcs7-detached", "unknown"] {
        let signed = sign(&case(name), &Options::default());
        let at = signed.windows(13).position(|w| w == b"[0 0 200 200]");
        let mut tampered = signed.clone();
        tampered[at.unwrap() + 5] = b'3';
        assert_golden(
            &format!("pades/foreign-{name}-tampered-content.pdf"),
            &tampered,
        );
    }
}
