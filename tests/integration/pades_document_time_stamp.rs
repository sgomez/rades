//! Augmentation to PAdES B-T: a document time stamp in a revision of its own.

use crate::common;

use common::pades::{sign, sign_with};
use common::pdf::streams::Coding;
use common::pdf::{PdfBuilder, one_page};
use common::{FixedRng, assert_golden};
use rades::DigestAlgorithm::Sha256;
use rades::pades::{
    CertificationLevel, Document, FieldSignature, Options, PdfError, SignatureContent,
    SignatureKind,
};
use rades::time_stamp::TimeStampError;
use rades::{Error, SignatureAlgorithm};

const ECDSA_SHA256: SignatureAlgorithm = SignatureAlgorithm::Ecdsa(Sha256);
const RESERVED: usize = 2560;
const WIDGET: &str = "/Type /Annot /Subtype /Widget /FT /Sig /F 132 /Rect [0 0 0 0] /P 3 0 R";

fn blank() -> Vec<u8> {
    one_page("", &[]).build()
}

fn streams() -> Vec<u8> {
    let pdf = PdfBuilder::new("1.7")
        .object(1, "<< /Type /Catalog /Pages 2 0 R >>")
        .object(2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>")
        .object(
            3,
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Resources << >> >>",
        );
    pdf.xref_stream(Coding::Flate, "/Root 1 0 R").build()
}

/// The pending time stamp, and the pdf it was made from, answered by `tests/tsa/<name>.tsr`.
fn stamp(pdf: &[u8], name: &str) -> Vec<u8> {
    let pending = try_pending(pdf).unwrap();
    let token = common::tsa::token(name, pending.request());
    pending.complete(&token).unwrap()
}

fn try_pending(pdf: &[u8]) -> Result<rades::pades::PendingDocumentTimeStamp, Error> {
    Document::open(pdf)
        .unwrap()
        .document_time_stamp(Sha256, RESERVED, &mut FixedRng(0x91))
}

fn last_dictionary(pdf: &[u8]) -> String {
    let text = String::from_utf8_lossy(pdf);
    let at = text.rfind("/Type /DocTimeStamp").unwrap();
    let start = text[..at].rfind(" obj\n").unwrap();
    let end = text[at..].find("/ByteRange").unwrap();
    text[start..at + end].to_owned()
}

#[test]
fn a_document_time_stamp_is_a_new_invisible_field_with_only_its_own_entries() {
    let signed = sign(&blank(), &Options::default());
    let stamped = stamp(&signed, "bt-doc-rsa");
    assert!(stamped.starts_with(&signed));

    let dictionary = last_dictionary(&stamped);
    assert!(dictionary.contains("/Type /DocTimeStamp"), "{dictionary}");
    assert!(
        dictionary.contains("/SubFilter /ETSI.RFC3161"),
        "{dictionary}"
    );
    for left_out in [
        "/M ",
        "/Reason",
        "/Location",
        "/Name",
        "/ContactInfo",
        "/Reference",
        "/Cert",
    ] {
        assert!(!dictionary.contains(left_out), "{left_out} in {dictionary}");
    }

    let document = Document::open(&stamped).unwrap();
    let [_, field] = document.signature_fields() else {
        panic!("{:?}", document.signature_fields());
    };
    assert_eq!(field.name(), "Signature2");
    let signature = field.signature().unwrap();
    assert_eq!(signature.kind(), SignatureKind::DocumentTimeStamp);
    assert!(matches!(
        signature.content(),
        SignatureContent::TimeStamp(_)
    ));
    assert!(!signature.bytes_follow());
    assert_golden("pades/bt-doc-rsa.pdf", &stamped);
}

#[test]
fn it_goes_over_a_pdf_with_cross_reference_streams() {
    let signed = sign(&streams(), &Options::default());
    let stamped = stamp(&signed, "bt-doc-xref-stream");
    assert!(stamped.starts_with(&signed));
    assert_golden("pades/bt-doc-xref-stream.pdf", &stamped);
}

#[test]
fn it_goes_through_a_certification_against_any_change_and_a_lock() {
    let certified = sign(
        &blank(),
        &Options::default().certify(CertificationLevel::NoChanges),
    );
    let stamped = stamp(&certified, "bt-doc-certified");
    assert!(stamped.starts_with(&certified));
    assert_golden("pades/bt-doc-certified.pdf", &stamped);

    for (name, lock, field) in [
        ("all", "/Action /All", "Signature1"),
        (
            "include",
            "/Action /Include /Fields [(Notes)]",
            "Signature1",
        ),
        (
            "exclude",
            "/Action /Exclude /Fields [(Signature500)]",
            "Signature500",
        ),
        (
            "first-name",
            "/Action /Include /Fields [(Signature1)]",
            "Signature2",
        ),
    ] {
        let form = one_page(
            "/AcroForm << /Fields [4 0 R 6 0 R] >>",
            &[
                (4, &format!("<< {WIDGET} /T (Approval) /Lock 5 0 R >>")),
                (5, &format!("<< /Type /SigFieldLock {lock} >>")),
                (6, "<< /FT /Tx /T (Notes) >>"),
            ],
        )
        .build();
        let locked = sign(&form, &Options::default().field("Approval"));
        let stamped = stamp(&locked, &format!("bt-doc-locked-{name}"));
        assert!(stamped.starts_with(&locked));
        let document = Document::open(&stamped).unwrap();
        assert_eq!(document.signature_fields()[1].name(), field);
        assert_golden(&format!("pades/bt-doc-locked-{name}.pdf"), &stamped);
    }
}

#[test]
fn a_signature_a_document_time_stamp_and_another_signature_keep_the_earlier_bytes() {
    let first = sign(&blank(), &Options::default());
    let stamped = stamp(&first, "bt-doc-rsa");
    let second = sign_with(&stamped, "signer-ecdsa", ECDSA_SHA256, &Options::default());
    assert!(second.starts_with(&stamped));

    let document = Document::open(&second).unwrap();
    let kinds: Vec<_> = document
        .signature_fields()
        .iter()
        .map(|field| field.signature().map(FieldSignature::kind))
        .collect();
    assert_eq!(
        kinds,
        [
            Some(SignatureKind::Signature),
            Some(SignatureKind::DocumentTimeStamp),
            Some(SignatureKind::Signature)
        ]
    );
    assert_golden("pades/bt-doc-between.pdf", &second);
}

#[test]
fn one_signature_can_have_both_routes() {
    let options = Options::default().time_stamp_allowance(2048);
    let signed = sign(&blank(), &options);
    let request = Document::open(&signed)
        .unwrap()
        .signature_time_stamp_request("Signature1", Sha256, None, &mut FixedRng(0x91))
        .unwrap();
    let token = common::tsa::token("bt-doc-both-signature", &request);
    let both = Document::open(&signed)
        .unwrap()
        .add_signature_time_stamp("Signature1", &token)
        .unwrap();
    let stamped = stamp(&both, "bt-doc-both");
    assert!(stamped.starts_with(&both));
    assert_golden("pades/bt-doc-both.pdf", &stamped);
}

#[test]
fn a_pdf_with_no_signature_is_refused() {
    assert_eq!(
        try_pending(&blank()).err(),
        Some(PdfError::NoSignature.into())
    );
    for (signature, refused) in [
        (
            "/Type /DocTimeStamp /SubFilter /ETSI.RFC3161 /Contents <3000>",
            true,
        ),
        ("/SubFilter /ETSI.CAdES.detached /Contents <0000>", true),
        ("/SubFilter /Other /Contents <3000>", false),
    ] {
        let field = format!("<< {WIDGET} /T (Signed) /V << {signature} >> >>");
        let pdf = one_page("/AcroForm << /Fields [4 0 R] >>", &[(4, &field)]).build();
        let expected = refused.then(|| PdfError::NoSignature.into());
        assert_eq!(try_pending(&pdf).err(), expected, "{signature}");
    }
}

#[test]
fn a_token_that_does_not_fit_gives_both_sizes() {
    let signed = sign(&blank(), &Options::default());
    let document = Document::open(&signed).unwrap();
    let pending = document
        .document_time_stamp(Sha256, 100, &mut FixedRng(0x91))
        .unwrap();
    let token = common::tsa::token("bt-doc-small", pending.request());
    let error = Error::Pdf(PdfError::NotEnoughSpace {
        needed: token.as_bytes().len(),
        reserved: 100,
    });
    assert_eq!(pending.complete(&token), Err(error));
}

#[test]
fn a_token_for_other_data_is_refused() {
    let signed = sign(&blank(), &Options::default());
    let pending = try_pending(&signed).unwrap();
    let other = {
        let other = sign(&blank(), &Options::default().reason("other"));
        let request = try_pending(&other).unwrap().request().clone();
        common::tsa::token("bt-doc-other", &request)
    };
    assert_eq!(
        pending.complete(&other),
        Err(TimeStampError::ImprintMismatch.into())
    );
}

#[test]
fn the_tampered_copy_matches_its_golden_vector() {
    let signed = sign(&blank(), &Options::default());
    let stamped = stamp(&signed, "bt-doc-rsa");
    let at = stamped.windows(13).position(|w| w == b"[0 0 200 200]");
    let mut content = stamped.clone();
    content[at.unwrap() + 5] = b'3';
    assert_golden("pades/bt-doc-rsa-tampered-content.pdf", &content);
}
