//! Certificate revocation lists (RFC 5280 §5), read from the bytes received.

mod read;

#[cfg(test)]
mod tests;

use std::sync::Arc;
use std::time::Duration;

use der::Decode;
use der::asn1::{BitString, ObjectIdentifier};
use sha2::{Digest as _, Sha256};
use x509_cert::ext::Extension;
use x509_cert::ext::pkix::{BaseCrlNumber, CrlReason, IssuingDistributionPoint};
use x509_cert::name::Name;
use x509_cert::spki::AlgorithmIdentifierOwned;

use crate::Error;
use crate::ber;
use read::Envelope;
pub(crate) use read::extensions;

const ID_DELTA_CRL_INDICATOR: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.27");
const ID_ISSUING_DISTRIBUTION_POINT: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.28");
const ID_REASON_CODE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.21");
const ID_INVALIDITY_DATE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.24");
const ID_CERTIFICATE_ISSUER: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.29");

/// A CRL, v1 or v2, whose signature nobody has verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Crl {
    /// Shared, since a report keeps the CRLs it used.
    der: Arc<[u8]>,
    issuer: Name,
    this_update: Duration,
    next_update: Option<Duration>,
    algorithm: AlgorithmIdentifierOwned,
    signature: Vec<u8>,
    extensions: Vec<Extension>,
    distribution_point: Option<IssuingDistributionPoint>,
    /// Some entry names the issuer of its certificate, as only an indirect CRL does.
    names_other_issuers: bool,
    unknown_critical_entry_extension: Option<ObjectIdentifier>,
}

/// Why a certificate was revoked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevocationReason {
    /// `unspecified`.
    Unspecified,
    /// `keyCompromise`.
    KeyCompromise,
    /// `cACompromise`.
    CaCompromise,
    /// `affiliationChanged`.
    AffiliationChanged,
    /// `superseded`.
    Superseded,
    /// `cessationOfOperation`.
    CessationOfOperation,
    /// `certificateHold`, which may be lifted.
    CertificateHold,
    /// `removeFromCRL`, only in a delta CRL.
    RemoveFromCrl,
    /// `privilegeWithdrawn`.
    PrivilegeWithdrawn,
    /// `aACompromise`.
    AaCompromise,
}

impl From<CrlReason> for RevocationReason {
    fn from(reason: CrlReason) -> Self {
        match reason {
            CrlReason::Unspecified => Self::Unspecified,
            CrlReason::KeyCompromise => Self::KeyCompromise,
            CrlReason::CaCompromise => Self::CaCompromise,
            CrlReason::AffiliationChanged => Self::AffiliationChanged,
            CrlReason::Superseded => Self::Superseded,
            CrlReason::CessationOfOperation => Self::CessationOfOperation,
            CrlReason::CertificateHold => Self::CertificateHold,
            CrlReason::RemoveFromCRL => Self::RemoveFromCrl,
            CrlReason::PrivilegeWithdrawn => Self::PrivilegeWithdrawn,
            CrlReason::AaCompromise => Self::AaCompromise,
        }
    }
}

/// What a CRL says of a serial number it lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CrlEntry {
    revocation_date: Duration,
    reason: Option<RevocationReason>,
}

impl CrlEntry {
    /// When the certificate was revoked, since the Unix epoch.
    #[must_use]
    pub fn revocation_date(&self) -> Duration {
        self.revocation_date
    }

    /// The reason code, `None` if the entry has none.
    #[must_use]
    pub fn reason(&self) -> Option<RevocationReason> {
        self.reason
    }
}

impl Crl {
    /// Reads a DER CRL.
    ///
    /// # Errors
    /// [`Error::InvalidCrl`] if the bytes are not one, or any of its entries cannot be read.
    pub fn from_der(der: &[u8]) -> Result<Self, Error> {
        Self::decode(der).map_err(|e| Error::InvalidCrl(e.to_string()))
    }

    fn decode(input: &[u8]) -> ber::Result<Self> {
        let envelope = Envelope::read(input)?;
        let v2 = match envelope.version {
            Some(version) if version.contents() == [1] => true,
            Some(_) => return Err(invalid()),
            None => false,
        };
        if envelope.signed_algorithm.raw() != envelope.algorithm.raw() {
            return Err(invalid());
        }
        if !v2 && envelope.extensions.is_some() {
            return Err(invalid());
        }
        let extensions = envelope.extensions.map(read::extensions).transpose()?;
        let extensions = extensions.unwrap_or_default();
        let distribution_point = find(&extensions, ID_ISSUING_DISTRIBUTION_POINT)
            .map(IssuingDistributionPoint::from_der)
            .transpose()?;
        find(&extensions, ID_DELTA_CRL_INDICATOR)
            .map(BaseCrlNumber::from_der)
            .transpose()?;

        let mut names_other_issuers = false;
        let mut unknown_critical_entry_extension = None;
        for entry in envelope.entries()? {
            let (_, _, entry_extensions) = entry?.decode()?;
            if !v2 && !entry_extensions.is_empty() {
                return Err(invalid());
            }
            for extension in entry_extensions {
                if extension.extn_id == ID_CERTIFICATE_ISSUER {
                    names_other_issuers = true;
                } else if extension.critical
                    && ![ID_REASON_CODE, ID_INVALIDITY_DATE].contains(&extension.extn_id)
                {
                    unknown_critical_entry_extension.get_or_insert(extension.extn_id);
                }
            }
        }

        let signature: BitString = envelope.signature.decode()?;
        Ok(Self {
            der: input.into(),
            issuer: envelope.issuer.decode()?,
            this_update: read::time(envelope.this_update)?,
            next_update: envelope.next_update.map(read::time).transpose()?,
            algorithm: envelope.algorithm.decode()?,
            signature: signature.as_bytes().ok_or_else(invalid)?.to_vec(),
            extensions,
            distribution_point,
            names_other_issuers,
            unknown_critical_entry_extension,
        })
    }

    /// The bytes received.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.der
    }

    /// The SHA-256 of the bytes received, by which a finding names the CRL.
    #[must_use]
    pub fn sha256(&self) -> [u8; 32] {
        Sha256::digest(&self.der).into()
    }

    /// The issuer, as an RFC 4514 string.
    #[must_use]
    pub fn issuer(&self) -> String {
        self.issuer.to_string()
    }

    /// When the status it states was known, since the Unix epoch.
    #[must_use]
    pub fn this_update(&self) -> Duration {
        self.this_update
    }

    /// When the next CRL is due at the latest, since the Unix epoch.
    #[must_use]
    pub fn next_update(&self) -> Option<Duration> {
        self.next_update
    }

    /// Whether it lists only the changes since a base CRL.
    #[must_use]
    pub fn is_delta(&self) -> bool {
        find(&self.extensions, ID_DELTA_CRL_INDICATOR).is_some()
    }

    /// Whether it may list certificates of other issuers.
    #[must_use]
    pub fn is_indirect(&self) -> bool {
        self.names_other_issuers
            || self
                .distribution_point
                .as_ref()
                .is_some_and(|point| point.indirect_crl)
    }

    /// Whether it covers only some revocation reasons (`onlySomeReasons`).
    #[must_use]
    pub fn is_limited_to_some_reasons(&self) -> bool {
        self.distribution_point
            .as_ref()
            .is_some_and(|point| point.only_some_reasons.is_some())
    }

    /// The entry of `serial_number`, big-endian as
    /// [`Certificate::serial_number`](crate::Certificate::serial_number) gives it.
    #[must_use]
    pub fn entry(&self, serial_number: &[u8]) -> Option<CrlEntry> {
        // Every entry was read when the CRL was built, so none of these fails.
        let envelope = Envelope::read(&self.der).ok()?;
        let entry = envelope
            .entries()
            .ok()?
            .filter_map(Result::ok)
            .find(|entry| entry.serial_number == serial_number)?;
        let (revocation_date, reason, _) = entry.decode().ok()?;
        Some(CrlEntry {
            revocation_date,
            reason: reason.map(RevocationReason::from),
        })
    }
}

impl Crl {
    /// The `TBSCertList` as received, which the signature is over.
    pub(crate) fn signed_part(&self) -> &[u8] {
        Envelope::read(&self.der).map_or(&[], |envelope| envelope.tbs.raw())
    }

    pub(crate) fn signature(&self) -> &[u8] {
        &self.signature
    }

    pub(crate) fn signature_algorithm(&self) -> &AlgorithmIdentifierOwned {
        &self.algorithm
    }

    pub(crate) fn issuer_name(&self) -> &Name {
        &self.issuer
    }

    pub(crate) fn extensions(&self) -> &[Extension] {
        &self.extensions
    }

    pub(crate) fn issuing_distribution_point(&self) -> Option<&IssuingDistributionPoint> {
        self.distribution_point.as_ref()
    }

    /// An entry's critical extension that rades cannot process, which rules out the whole CRL.
    pub(crate) fn unknown_critical_entry_extension(&self) -> Option<ObjectIdentifier> {
        self.unknown_critical_entry_extension
    }
}

fn find(extensions: &[Extension], id: ObjectIdentifier) -> Option<&[u8]> {
    extensions
        .iter()
        .find(|extension| extension.extn_id == id)
        .map(|extension| extension.extn_value.as_bytes())
}

fn invalid() -> ber::Error {
    der::Error::from(der::ErrorKind::Failed).into()
}
