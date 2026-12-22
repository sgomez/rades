//! PDFs changed after a signature that forbids it, so that the oracles prove that they read DSS's warnings.

use crate::common;

use common::pades::{RSA_SHA256, SIGNING_TIME};
use common::pdf::{one_page, replace};
use rades::SigningTime;
use rades::cades::{self, Content};
use rades::pades::{CertificationLevel, Document, SignatureContent};

pub const SPACE: usize = 4096;
pub const BYTE_RANGE: &str = "[0 1111111111 2222222222 3333333333]";

/// Fills the `/ByteRange` and the `/Contents` of the only signature of `pdf`, laid out by hand
/// to have a certification and a lock.
pub fn fill(pdf: &[u8]) -> Vec<u8> {
    let empty = format!("<{}>", "0".repeat(SPACE * 2));
    let found = pdf.windows(empty.len()).position(|w| w == empty.as_bytes());
    let (start, end) = (found.unwrap(), found.unwrap() + empty.len());
    let range = format!("[0 {start:010} {end:010} {:010}]", pdf.len() - end);
    let pdf = replace(pdf, BYTE_RANGE, &range);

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
    let cms = pending.complete(&[value]).unwrap();
    let hex = common::hex(&cms);
    replace(
        &pdf,
        &empty,
        &format!("<{hex:0<width$}>", width = SPACE * 2),
    )
}

#[test]
fn a_field_that_the_certification_and_the_lock_forbid_matches_its_golden_vector() {
    let reference = |method: &str, parameters: &str| {
        format!(
            "<< /Type /SigRef /TransformMethod /{method} /Data 1 0 R \
             /TransformParams << /Type /TransformParams /V /1.2 {parameters} >> >>"
        )
    };
    let signature = format!(
        "<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /ETSI.CAdES.detached \
         /M (D:20261021120000Z) /V 1 /Reference [{} {}] /ByteRange {BYTE_RANGE} /Contents <{}> >>",
        reference("DocMDP", "/P 1"),
        reference("FieldMDP", "/Action /All"),
        "0".repeat(SPACE * 2),
    );
    let unsigned = one_page(
        "/AcroForm 6 0 R /Perms << /DocMDP 5 0 R >>",
        &[
            (
                4,
                "<< /Type /Annot /Subtype /Widget /FT /Sig /T (Author) /V 5 0 R /F 132 \
                 /Rect [0 0 0 0] /P 3 0 R /Lock << /Type /SigFieldLock /Action /All /P 1 >> >>",
            ),
            (5, &signature),
            (6, "<< /Fields [4 0 R] /SigFlags 3 >>"),
        ],
    );
    let end = unsigned.len();
    // DSS finds a locked field only if it is added or removed, not if its value changes.
    let changed = unsigned
        .clone()
        .object(6, "<< /Fields [4 0 R 7 0 R] /SigFlags 3 >>")
        .object(7, "<< /FT /Tx /T (Notes) >>")
        .table("/Root 1 0 R");
    let signed = fill(&unsigned.build());
    let pdf = [&signed, &changed.build()[end..]].concat();

    let document = Document::open(&pdf).unwrap();
    let author = document.signature_fields()[0].signature().unwrap();
    assert!(matches!(author.content(), SignatureContent::Cms(_)));
    assert!(author.bytes_follow());
    let certification = document.certification();
    assert_eq!(certification, Some(CertificationLevel::NoChanges));
    common::assert_golden("pades/field-after-lock.pdf", &pdf);
}
