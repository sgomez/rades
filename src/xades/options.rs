//! What the caller chooses beyond the certificate, the algorithm and the signing time.

use super::Canonicalization;
use crate::{Error, xml};

/// `XAdES` options; none of them writes a property EN 319 132-1 forbids at baseline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    signature_canonicalization: Canonicalization,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            signature_canonicalization: Canonicalization::Exclusive,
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

    /// The canonicalization of what rades writes; the ones with comments are never created.
    pub(super) fn written_canonicalization(&self) -> Result<xml::Canonicalization, Error> {
        let method = match self.signature_canonicalization {
            Canonicalization::Inclusive10 => xml::Method::Inclusive10,
            Canonicalization::Inclusive11 => xml::Method::Inclusive11,
            Canonicalization::Exclusive => xml::Method::Exclusive,
            _ => return Err(Error::CanonicalizationWithComments),
        };
        Ok(xml::Canonicalization::new(method, false))
    }
}
