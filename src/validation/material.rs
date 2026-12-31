//! What the caller downloaded to build and check chains with; never the trust anchors.

use crate::ber;
use crate::cms::ID_SIGNED_DATA;
use crate::cms::read::{ContentInfo, SEQUENCE, SignedData};
use crate::ocsp::OcspResponse;
use crate::{Certificate, Crl, Error};

/// Validation material, which the caller adds to on each round.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ValidationMaterial {
    certificates: Vec<Certificate>,
    crls: Vec<Crl>,
    ocsp_responses: Vec<OcspResponse>,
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

    /// Adds what a `caIssuers` URL returned: one DER certificate, or a certs-only CMS in DER or
    /// BER. None of its certificates is trusted.
    ///
    /// # Errors
    /// [`Error::InvalidCertificate`] if `download` is neither, and then nothing is added.
    pub fn add_ca_issuers(&mut self, download: &[u8]) -> Result<(), Error> {
        if let Ok(certificate) = Certificate::from_der(download) {
            self.add_certificate(certificate);
            return Ok(());
        }
        let certificates = certs_only(download).map_err(|e| {
            let reason = format!("neither a der certificate nor a certs-only cms: {e}");
            Error::InvalidCertificate(reason)
        })?;
        self.certificates.extend(certificates);
        Ok(())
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

/// The certificates of a `SignedData` that signs nothing (RFC 5652, section 5).
fn certs_only(input: &[u8]) -> ber::Result<Vec<Certificate>> {
    let invalid = || ber::Error::from(der::Error::from(der::ErrorKind::Failed));
    let content_info = ContentInfo::from_ber(input)?;
    if content_info.content_type != ID_SIGNED_DATA {
        return Err(invalid());
    }
    let signed_data = SignedData::from_element(content_info.content)?;
    if signed_data.content.is_some() || !signed_data.signer_infos.is_empty() {
        return Err(invalid());
    }
    // The other choices of `CertificateChoices` are no X.509 certificates.
    let certificates = signed_data.certificates.iter();
    let certificates = certificates.filter(|choice| choice.tag() == SEQUENCE);
    let certificates: Vec<_> = certificates
        .map(|choice| Ok(Certificate::decode(choice.raw())?))
        .collect::<ber::Result<_>>()?;
    if certificates.is_empty() {
        return Err(invalid());
    }
    Ok(certificates)
}
