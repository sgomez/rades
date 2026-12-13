//! What a signer may ask for beyond the signature algorithm and time.

use crate::Certificate;
use crate::cades::{self, Certificates};

/// PAdES options beyond the signature algorithm and time.
///
/// What EN 319 142-1 forbids in a PDF signature has no option here.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct Options {
    pub(super) cades: cades::Options,
    pub(super) field: Option<String>,
}

impl Options {
    /// Names the new signature field; without it, the field is the first free `SignatureN`.
    #[must_use]
    pub fn new_field(mut self, name: impl Into<String>) -> Self {
        self.field = Some(name.into());
        self
    }

    /// Embeds these certificates next to the signer's, typically its chain.
    #[must_use]
    pub fn chain(mut self, chain: Vec<Certificate>) -> Self {
        self.cades = self.cades.certificates(Certificates::Chain(chain));
        self
    }
}
