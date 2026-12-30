//! What the caller downloaded to build and check chains with; never the trust anchors.

use crate::{Certificate, Crl};

/// Validation material, which the caller adds to on each round.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ValidationMaterial {
    certificates: Vec<Certificate>,
    crls: Vec<Crl>,
}

impl ValidationMaterial {
    /// No material.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds `certificate`, which a chain may go through but is never trusted.
    pub fn add_certificate(&mut self, certificate: Certificate) {
        self.certificates.push(certificate);
    }

    /// The certificates, in the order added.
    #[must_use]
    pub fn certificates(&self) -> &[Certificate] {
        &self.certificates
    }

    /// Adds `crl`.
    pub fn add_crl(&mut self, crl: Crl) {
        self.crls.push(crl);
    }

    /// The CRLs, in the order added.
    #[must_use]
    pub fn crls(&self) -> &[Crl] {
        &self.crls
    }
}
