//! Signing over signatures that rades did not make, or cannot decode.

use crate::common;

use common::assert_golden;
use common::foreign::{Contents, foreign};
use common::pades::sign;
use rades::pades::{Document, Options, SignatureContent, SignatureKind};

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
