//! The signer's X.509 certificate.

use std::time::Duration;

use der::asn1::{ObjectIdentifier, UintRef};
use der::pem::PemLabel;
use der::{Decode, Document, Sequence};
use sha2::{Digest as _, Sha256};

mod dn;
pub(crate) use dn::{string as attribute_text, text as directory_text};

use crate::Error;
use crate::algorithm::ID_ED25519;
use crate::ber::Element;
use crate::cms::read::SEQUENCE;

pub(crate) const RSA_ENCRYPTION: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
const EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");

/// An X.509 certificate (RFC 5280).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Certificate {
    /// As received: encoding `inner` again could change the bytes its issuer signed.
    der: Vec<u8>,
    inner: x509_cert::Certificate,
    subject_attributes: Vec<(ObjectIdentifier, String)>,
}

/// The certificate's public key, as far as signing needs it.
pub(crate) enum PublicKey {
    Rsa { modulus_len: usize },
    Ec { curve: Curve },
    UnsupportedCurve(String),
    Ed25519,
    Other(ObjectIdentifier),
}

impl PublicKey {
    pub(crate) fn name(&self) -> String {
        match self {
            Self::Rsa { .. } => "RSA".to_owned(),
            Self::Ec { .. } | Self::UnsupportedCurve(_) => "EC".to_owned(),
            Self::Ed25519 => "Ed25519".to_owned(),
            Self::Other(oid) => oid.to_string(),
        }
    }
}

/// The elliptic curves ECDSA signs on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Curve {
    P256,
    P384,
    P521,
}

impl Curve {
    fn from_oid(oid: ObjectIdentifier) -> Option<Self> {
        match oid.to_string().as_str() {
            "1.2.840.10045.3.1.7" => Some(Self::P256),
            "1.3.132.0.34" => Some(Self::P384),
            "1.3.132.0.35" => Some(Self::P521),
            _ => None,
        }
    }

    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::P256 => "P-256",
            Self::P384 => "P-384",
            Self::P521 => "P-521",
        }
    }

    /// Length in bytes of the curve's order.
    pub(crate) fn order_len(self) -> usize {
        match self {
            Self::P256 => 32,
            Self::P384 => 48,
            Self::P521 => 66,
        }
    }
}

#[derive(Sequence)]
struct RsaPublicKey<'a> {
    modulus: UintRef<'a>,
    public_exponent: UintRef<'a>,
}

impl Certificate {
    /// Parses a DER certificate.
    ///
    /// # Errors
    /// [`Error::InvalidCertificate`] if the bytes are not one.
    pub fn from_der(der: &[u8]) -> Result<Self, Error> {
        Self::decode(der).map_err(|e| Error::InvalidCertificate(e.to_string()))
    }

    /// Parses a PEM certificate.
    ///
    /// # Errors
    /// [`Error::InvalidCertificate`] if the text is not one.
    pub fn from_pem(pem: &str) -> Result<Self, Error> {
        Document::from_pem(pem)
            .and_then(|(label, document)| {
                x509_cert::Certificate::validate_pem_label(label)?;
                Self::decode(document.as_bytes())
            })
            .map_err(|e| Error::InvalidCertificate(e.to_string()))
    }

    /// The subject, as an RFC 4514 string.
    #[must_use]
    pub fn subject(&self) -> String {
        self.inner.tbs_certificate().subject().to_string()
    }

    /// The issuer, as an RFC 4514 string.
    #[must_use]
    pub fn issuer(&self) -> String {
        self.inner.tbs_certificate().issuer().to_string()
    }

    /// The serial number, big-endian.
    #[must_use]
    pub fn serial_number(&self) -> &[u8] {
        self.inner.tbs_certificate().serial_number().as_bytes()
    }

    /// The first instant of validity, since the Unix epoch.
    #[must_use]
    pub fn not_before(&self) -> Duration {
        self.inner
            .tbs_certificate()
            .validity()
            .not_before
            .to_unix_duration()
    }

    /// The last instant of validity, since the Unix epoch.
    #[must_use]
    pub fn not_after(&self) -> Duration {
        self.inner
            .tbs_certificate()
            .validity()
            .not_after
            .to_unix_duration()
    }

    /// The subject's attributes in DN order, as encoded: the reverse of [`Self::subject`]'s.
    #[must_use]
    pub fn subject_attributes(&self) -> &[(ObjectIdentifier, String)] {
        &self.subject_attributes
    }

    /// The issuer's attributes in DN order, as [`Self::subject_attributes`].
    pub(crate) fn issuer_attributes(&self) -> Vec<(ObjectIdentifier, String)> {
        dn::attributes(self.inner.tbs_certificate().issuer())
    }

    /// The SHA-256 of the DER received, by which a finding names the certificate.
    #[must_use]
    pub fn sha256(&self) -> [u8; 32] {
        Sha256::digest(&self.der).into()
    }

    pub(crate) fn decode(der: &[u8]) -> der::Result<Self> {
        let inner = x509_cert::Certificate::from_der(der)?;
        let subject_attributes = dn::attributes(inner.tbs_certificate().subject());
        Ok(Self {
            der: der.to_vec(),
            inner,
            subject_attributes,
        })
    }

    /// The bytes received.
    pub(crate) fn der(&self) -> &[u8] {
        &self.der
    }

    /// What its issuer signed, as received.
    pub(crate) fn tbs(&self) -> Option<&[u8]> {
        let mut fields = Element::from_ber(&self.der).ok()?.children(SEQUENCE).ok()?;
        Some(fields.read().ok()?.raw())
    }

    pub(crate) fn inner(&self) -> &x509_cert::Certificate {
        &self.inner
    }

    pub(crate) fn public_key(&self) -> Result<PublicKey, Error> {
        let spki = self.inner.tbs_certificate().subject_public_key_info();
        let oid = spki.algorithm.oid;
        if oid == EC_PUBLIC_KEY {
            let curve = spki
                .algorithm
                .parameters
                .as_ref()
                .and_then(|p| p.decode_as::<ObjectIdentifier>().ok())
                .ok_or_else(|| {
                    Error::InvalidCertificate("ec key without named curve".to_owned())
                })?;
            return Ok(Curve::from_oid(curve).map_or_else(
                || PublicKey::UnsupportedCurve(curve.to_string()),
                |curve| PublicKey::Ec { curve },
            ));
        }
        if oid == ID_ED25519 {
            return Ok(PublicKey::Ed25519);
        }
        if oid != RSA_ENCRYPTION {
            return Ok(PublicKey::Other(oid));
        }
        let bits = spki
            .subject_public_key
            .as_bytes()
            .ok_or_else(|| Error::InvalidCertificate("rsa key is not whole bytes".to_owned()))?;
        let key =
            RsaPublicKey::from_der(bits).map_err(|e| Error::InvalidCertificate(e.to_string()))?;
        Ok(PublicKey::Rsa {
            modulus_len: key.modulus.as_bytes().len(),
        })
    }
}
