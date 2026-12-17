//! What the caller chooses beyond the certificate, the algorithm and the signing time.

use crate::xml;

/// A canonicalization rades creates: one of the three without comments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Canonicalization {
    /// Canonical XML 1.0.
    Inclusive10,
    /// Canonical XML 1.1.
    Inclusive11,
    /// Exclusive XML Canonicalization 1.0.
    Exclusive,
}

impl Canonicalization {
    pub(super) fn engine(self) -> xml::Canonicalization {
        let method = match self {
            Self::Inclusive10 => xml::Method::Inclusive10,
            Self::Inclusive11 => xml::Method::Inclusive11,
            Self::Exclusive => xml::Method::Exclusive,
        };
        xml::Canonicalization::new(method, false)
    }
}

/// `XAdES` options; none of them writes a property EN 319 132-1 forbids at baseline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    pub(super) signature_canonicalization: Canonicalization,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            signature_canonicalization: Canonicalization::Exclusive,
        }
    }
}

impl Options {
    /// Canonicalization of what rades writes, `ds:SignedInfo` and `xades:SignedProperties`;
    /// exclusive by default.
    #[must_use]
    pub fn signature_canonicalization(mut self, canonicalization: Canonicalization) -> Self {
        self.signature_canonicalization = canonicalization;
        self
    }
}
