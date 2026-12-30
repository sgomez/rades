//! An OCSP response as received.

use std::time::Duration;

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
        self.singles
            .iter()
            .find(|single| {
                HashFunction::from_oid(single.cert_id.hash_algorithm.oid).is_some_and(|hash| {
                    CertId::of(certificate, issuer, hash)
                        .is_ok_and(|asked| asked.names(&single.cert_id))
                })
            })
            .map(|single| &single.entry)
    }
}

#[cfg_attr(not(test), expect(dead_code, reason = "judging revocation reads them"))]
impl OcspResponse {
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

#[cfg_attr(not(test), expect(dead_code, reason = "judging revocation reads them"))]
impl OcspEntry {
    /// The `singleExtensions`, such as `archiveCutOff`.
    pub(crate) fn extensions(&self) -> &[Extension] {
        &self.extensions
    }
}
