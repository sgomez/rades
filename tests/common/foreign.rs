//! PDFs with a signature that rades did not make, laid out by hand.

use std::ops::Range;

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
    let foreign = Foreign {
        sub_filter,
        ..Foreign::default()
    };
    foreign.build(|covered| match contents {
        Contents::Cms => cms(covered),
        Contents::Garbage => vec![0xde, 0xad, 0xbe, 0xef],
        Contents::Zeros => Vec::new(),
    })
}

/// The signature dictionary of a PDF laid out by hand.
pub struct Foreign<'a> {
    pub sub_filter: &'a str,
    /// Its entries besides those every signature has.
    pub entries: &'a str,
    /// The `/ByteRange` of a file whose `/Contents` take these offsets and with that length.
    pub byte_range: fn(Range<usize>, usize) -> Vec<usize>,
}

impl Default for Foreign<'_> {
    fn default() -> Self {
        Self {
            sub_filter: "ETSI.CAdES.detached",
            entries: "/M (D:20261021120000Z)",
            byte_range: whole,
        }
    }
}

/// The `/ByteRange` that leaves out only the `/Contents`.
pub fn whole(contents: Range<usize>, length: usize) -> Vec<usize> {
    vec![0, contents.start, contents.end, length - contents.end]
}

impl Foreign<'_> {
    /// The PDF, whose `/Contents` are what `sign` makes of the bytes the `/ByteRange` covers.
    pub fn build(&self, sign: impl FnOnce(&[u8]) -> Vec<u8>) -> Vec<u8> {
        let empty = "0".repeat(SPACE * 2);
        let Self {
            sub_filter,
            entries,
            ..
        } = self;
        let kind = match *sub_filter {
            "ETSI.RFC3161" => "DocTimeStamp",
            _ => "Sig",
        };
        let signature = format!(
            "<< /Type /{kind} /Filter /Adobe.PPKLite /SubFilter /{sub_filter} {entries} \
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
        let numbers = (self.byte_range)(start..end, pdf.len());
        let (first, others) = numbers.split_first().unwrap();
        let others: Vec<_> = others.iter().map(|n| format!("{n:010}")).collect();
        let range = format!("[{first} {}]", others.join(" "));
        let pdf = replace(&pdf, BYTE_RANGE, &format!("{range:0$}", BYTE_RANGE.len()));
        let covered: Vec<_> = numbers
            .chunks_exact(2)
            .filter_map(|pair| pdf.get(pair[0]..pair[0] + pair[1]))
            .collect();
        let hex = super::hex(&sign(&covered.concat()));
        replace(
            &pdf,
            &format!("<{empty}>"),
            &format!("<{hex:0<width$}>", width = SPACE * 2),
        )
    }
}

/// A valid CMS over `covered`, with `signing-time`.
pub fn cms(covered: &[u8]) -> Vec<u8> {
    let pending = cades::sign(
        Content::Detached(covered),
        &super::certificate("signer-rsa"),
        RSA_SHA256,
        SigningTime::from_unix_seconds(SIGNING_TIME).unwrap(),
        &cades::Options::default(),
    )
    .unwrap();
    let value = super::sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
    pending.complete(&[value]).unwrap()
}
