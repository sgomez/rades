//! What the caller chooses beyond the certificate, the algorithm and the signing time.

use super::Canonicalization;
use crate::{Error, xml};

/// `XAdES` options; none of them writes a property EN 319 132-1 forbids at baseline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    signature_canonicalization: Canonicalization,
    content_canonicalization: Canonicalization,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            signature_canonicalization: Canonicalization::Exclusive,
            content_canonicalization: Canonicalization::Inclusive11,
        }
    }
}

impl Options {
    /// Canonicalization of what rades writes, `ds:SignedInfo` and `xades:SignedProperties`:
    /// one of the three without comments, exclusive by default.
    #[must_use]
    pub fn signature_canonicalization(mut self, canonicalization: Canonicalization) -> Self {
        self.signature_canonicalization = canonicalization;
        self
    }

    /// Canonicalization of the caller's XML content: one of the three without comments, C14N 1.1
    /// by default.
    #[must_use]
    pub fn content_canonicalization(mut self, canonicalization: Canonicalization) -> Self {
        self.content_canonicalization = canonicalization;
        self
    }

    /// The canonicalization of what rades writes.
    pub(super) fn written_canonicalization(&self) -> Result<xml::Canonicalization, Error> {
        created(self.signature_canonicalization)
    }

    /// The canonicalization of the caller's XML content.
    pub(super) fn content_c14n(&self) -> Result<xml::Canonicalization, Error> {
        created(self.content_canonicalization)
    }
}

/// The ones with comments are never created.
fn created(canonicalization: Canonicalization) -> Result<xml::Canonicalization, Error> {
    let method = match canonicalization {
        Canonicalization::Inclusive10 => xml::Method::Inclusive10,
        Canonicalization::Inclusive11 => xml::Method::Inclusive11,
        Canonicalization::Exclusive => xml::Method::Exclusive,
        _ => return Err(Error::CanonicalizationWithComments),
    };
    Ok(xml::Canonicalization::new(method, false))
}
