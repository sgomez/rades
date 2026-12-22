//! What the `/Contents` of a signature dictionary holds, as its `/SubFilter` says.

use crate::cades::{self, DecodedSignature};
use crate::time_stamp::TimeStampToken;

/// The decoded `/Contents` of a signature, or why it could not be.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SignatureContent {
    /// The CMS of an `ETSI.CAdES.detached`, `adbe.pkcs7.detached` or `adbe.pkcs7.sha1` signature,
    /// or of one with another `/SubFilter` or none, which [`cades::Defect::UnknownSubFilter`] tells.
    Cms(DecodedSignature),
    /// The token of an `ETSI.RFC3161` document time stamp.
    TimeStamp(Box<TimeStampToken>),
    /// The space is reserved but holds only zeros.
    Unfilled,
    /// Left as written: the bytes cannot be decoded.
    Raw {
        /// What stopped it.
        reason: String,
    },
}

pub(super) fn read(sub_filter: Option<&str>, contents: &[u8]) -> SignatureContent {
    if contents.iter().all(|byte| *byte == 0) {
        return SignatureContent::Unfilled;
    }
    let decoded = match sub_filter {
        Some("ETSI.CAdES.detached" | "adbe.pkcs7.detached" | "adbe.pkcs7.sha1") => {
            cades::decode_padded(contents)
                .map(SignatureContent::Cms)
                .map_err(|error| error.to_string())
        }
        Some("ETSI.RFC3161") => TimeStampToken::read_padded(contents)
            .map(|token| SignatureContent::TimeStamp(Box::new(token)))
            .map_err(|error| error.to_string()),
        other => cades::decode_padded(contents)
            .map(|mut cms| {
                cms.tolerate(cades::Defect::UnknownSubFilter);
                SignatureContent::Cms(cms)
            })
            .map_err(|error| match other {
                Some(other) => format!("the /SubFilter /{other} is not one rades reads: {error}"),
                None => format!("no /SubFilter: {error}"),
            }),
    };
    decoded.unwrap_or_else(|reason| SignatureContent::Raw { reason })
}
