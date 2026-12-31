//! An OCSP response as received.

use std::time::Duration;

use sha2::{Digest as _, Sha256};
use x509_cert::ext::Extension;
use x509_cert::name::Name;
use x509_cert::spki::AlgorithmIdentifierOwned;

use super::CertId;
use crate::validation::HashFunction;
use crate::{Certificate, Error, RevocationReason};

/// A successful basic OCSP response, whose signature nobody has verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OcspResponse {
    pub(super) der: Vec<u8>,
    /// The `ResponseData` as received.
    pub(super) signed: Vec<u8>,
    pub(super) algorithm: AlgorithmIdentifierOwned,
    pub(super) signature: Vec<u8>,
    pub(super) certificates: Vec<Certificate>,
    pub(super) responder: ResponderId,
    pub(super) produced_at: Duration,
    pub(super) singles: Vec<Single>,
    pub(super) extensions: Vec<Extension>,
}

/// Who says it signed a response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ResponderId {
    Name(Name),
    /// The SHA-1 of its public key.
    KeyHash(Vec<u8>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Single {
    pub(super) cert_id: CertId,
    pub(super) entry: OcspEntry,
}

/// What a response says of a certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OcspEntry {
    pub(super) status: OcspStatus,
    pub(super) this_update: Duration,
    pub(super) next_update: Option<Duration>,
    pub(super) extensions: Vec<Extension>,
}

/// The status of a certificate in an OCSP response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OcspStatus {
    /// Not revoked, as far as the responder knows.
    Good,
    /// Revoked, or on hold.
    Revoked {
        /// When, since the Unix epoch.
        time: Duration,
        /// Why, `None` if the response does not say.
        reason: Option<RevocationReason>,
    },
    /// The responder does not know the certificate.
    Unknown,
}

impl OcspEntry {
    /// The status of the certificate.
    #[must_use]
    pub fn status(&self) -> OcspStatus {
        self.status
    }

    /// When the status was known to be right, since the Unix epoch.
    #[must_use]
    pub fn this_update(&self) -> Duration {
        self.this_update
    }

    /// When newer status is due at the latest, since the Unix epoch.
    #[must_use]
    pub fn next_update(&self) -> Option<Duration> {
        self.next_update
    }
}

impl OcspResponse {
    /// Reads a DER `OCSPResponse`, such as a cached one.
    ///
    /// # Errors
    /// - [`OcspError::Malformed`](super::OcspError::Malformed) if the bytes are not one.
    /// - [`OcspError::Refused`](super::OcspError::Refused) if its status is an error.
    /// - [`OcspError::UnsupportedResponseType`](super::OcspError::UnsupportedResponseType) if it is not a basic one.
    pub fn from_der(der: &[u8]) -> Result<Self, Error> {
        Ok(Self::read(der)?)
    }

    /// The bytes received.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.der
    }

    /// When the responder signed, since the Unix epoch.
    #[must_use]
    pub fn produced_at(&self) -> Duration {
        self.produced_at
    }

    /// What the response says of `certificate`, which `issuer` issued; `None` if nothing.
    #[must_use]
    pub fn entry(&self, certificate: &Certificate, issuer: &Certificate) -> Option<&OcspEntry> {
        self.entries(certificate, issuer).next()
    }

    /// The SHA-256 of the bytes received, by which a finding names the response.
    #[must_use]
    pub fn sha256(&self) -> [u8; 32] {
        Sha256::digest(&self.der).into()
    }
}

impl OcspResponse {
    /// Every one of `certificate`, since a response may repeat it.
    pub(crate) fn entries(
        &self,
        certificate: &Certificate,
        issuer: &Certificate,
    ) -> impl Iterator<Item = &OcspEntry> {
        let singles = self.singles.iter().filter(|single| {
            let id = &single.cert_id;
            id.serial_number.as_bytes() == certificate.serial_number()
                && HashFunction::from_oid(id.hash_algorithm.oid).is_some_and(|hash| {
                    CertId::of(certificate, issuer, hash).is_ok_and(|asked| asked.names(id))
                })
        });
        singles.map(|single| &single.entry)
    }

    /// Those of the certificates it is about.
    pub(crate) fn serial_numbers(&self) -> impl Iterator<Item = &[u8]> {
        let singles = self.singles.iter();
        singles.map(|single| single.cert_id.serial_number.as_bytes())
    }

    /// The `ResponseData` as received, which the signature is over.
    pub(crate) fn signed_part(&self) -> &[u8] {
        &self.signed
    }

    pub(crate) fn signature(&self) -> &[u8] {
        &self.signature
    }

    pub(crate) fn signature_algorithm(&self) -> &AlgorithmIdentifierOwned {
        &self.algorithm
    }

    /// The certificates it embeds, to find the responder's in.
    pub(crate) fn certificates(&self) -> &[Certificate] {
        &self.certificates
    }

    pub(crate) fn responder(&self) -> &ResponderId {
        &self.responder
    }

    pub(crate) fn extensions(&self) -> &[Extension] {
        &self.extensions
    }
}

impl OcspEntry {
    /// The `singleExtensions`, such as `archiveCutOff`.
    pub(crate) fn extensions(&self) -> &[Extension] {
        &self.extensions
    }
}
