//! What the caller downloaded to build and check chains with; never the trust anchors.

use crate::Crl;
use crate::ocsp::OcspResponse;

/// Validation material, which the caller adds to on each round.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ValidationMaterial {
    crls: Vec<Crl>,
    ocsp_responses: Vec<OcspResponse>,
}

impl ValidationMaterial {
    /// No material.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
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

    /// Adds `response`.
    pub fn add_ocsp_response(&mut self, response: OcspResponse) {
        self.ocsp_responses.push(response);
    }

    /// The OCSP responses, in the order added.
    #[must_use]
    pub fn ocsp_responses(&self) -> &[OcspResponse] {
        &self.ocsp_responses
    }
}
