//! PDFs with a signature that rades did not make, laid out by hand.

use rades::SigningTime;
use rades::cades::{self, Content};

use super::pades::{RSA_SHA256, SIGNING_TIME};
use super::pdf::{one_page, replace};

const SPACE: usize = 4096;
const BYTE_RANGE: &str = "[0 1111111111 2222222222 3333333333]";

pub enum Contents {
    /// A valid CMS over the covered bytes.
    Cms,
    /// Bytes that are no DER.
    Garbage,
    /// Only zeros.
    Zeros,
}

/// A PDF whose only field `Foreign` holds a signature of that `/SubFilter`, laid out by hand.
pub fn foreign(sub_filter: &str, contents: &Contents) -> Vec<u8> {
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
                &super::certificate("signer-rsa"),
                RSA_SHA256,
                SigningTime::from_unix_seconds(SIGNING_TIME).unwrap(),
                &cades::Options::default(),
            )
            .unwrap();
            let value = super::sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
            super::hex(&pending.complete(&[value]).unwrap())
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
