//! What the caller gives to build and check chains with, besides the trust anchors.

use crate::Certificate;

/// The certificates validation may build a chain through; none of them is ever trusted.
///
/// It owns them, so that the caller can add more and validate again.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ValidationMaterial {
    certificates: Vec<Certificate>,
}

impl ValidationMaterial {
    /// With nothing in it.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a certificate, such as that of an intermediate CA.
    pub fn add_certificate(&mut self, certificate: Certificate) {
        self.certificates.push(certificate);
    }

    /// The certificates added, in order.
    #[must_use]
    pub fn certificates(&self) -> &[Certificate] {
        &self.certificates
    }
}
