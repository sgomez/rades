//! Values that cross the two signing phases, shared by every format.

use std::time::Duration;

use der::asn1::OctetString;
use der::{DateTime, Encode};
use x509_cert::time::Time;

use crate::certificate::PublicKey;
use crate::cms::DigestInfo;
use crate::{Certificate, DigestAlgorithm, Error, SignatureAlgorithm, ecdsa};

/// The time the signer claims to sign at, in UTC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SigningTime(DateTime);

impl SigningTime {
    /// Signing time `seconds` after the Unix epoch.
    ///
    /// # Errors
    /// [`Error::SigningTimeOutOfRange`] past the year 9999.
    pub fn from_unix_seconds(seconds: u64) -> Result<Self, Error> {
        DateTime::from_unix_duration(Duration::from_secs(seconds))
            .map(Self)
            .map_err(|_| Error::SigningTimeOutOfRange)
    }

    /// A PDF date in UTC (ISO 32000-1, section 7.9.4).
    pub(crate) fn to_pdf_date(self) -> String {
        let t = self.0;
        format!(
            "D:{:04}{:02}{:02}{:02}{:02}{:02}Z",
            t.year(),
            t.month(),
            t.day(),
            t.hour(),
            t.minutes(),
            t.seconds()
        )
    }

    /// An `xsd:dateTime` in UTC, as XAdES `SigningTime` asks.
    pub(crate) fn to_xml(self) -> String {
        let t = self.0;
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
            t.year(),
            t.month(),
            t.day(),
            t.hour(),
            t.minutes(),
            t.seconds()
        )
    }

    pub(crate) fn date_time(self) -> DateTime {
        self.0
    }

    pub(crate) fn from_time(time: Time) -> Self {
        Self(time.to_date_time())
    }

    /// `UTCTime` up to 2049 and `GeneralizedTime` from 2050, as RFC 5652 asks.
    pub(crate) fn to_time(self) -> Time {
        Time::from(self.0)
    }
}

/// What the key signs: the bytes, and the algorithm to sign them with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataToSign {
    bytes: Vec<u8>,
    algorithm: SignatureAlgorithm,
}

impl DataToSign {
    pub(crate) fn new(bytes: Vec<u8>, algorithm: SignatureAlgorithm) -> Self {
        Self { bytes, algorithm }
    }

    /// The bytes to sign, for a key that hashes them itself.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The signature algorithm the caller named in phase 1.
    #[must_use]
    pub fn algorithm(&self) -> SignatureAlgorithm {
        self.algorithm
    }

    /// The digest of the bytes, for a key that signs hashes.
    ///
    /// # Errors
    /// [`Error::AlgorithmWithoutDigest`] for Ed25519, which signs the bytes themselves.
    pub fn digest(&self) -> Result<Vec<u8>, Error> {
        Ok(self.digest_algorithm()?.digest(&self.bytes))
    }

    /// The DER `DigestInfo` of the digest, for a key that signs it raw under PKCS#1 v1.5.
    ///
    /// # Errors
    /// [`Error::AlgorithmWithoutDigest`] for Ed25519, and [`Error::Encoding`] if the structure
    /// cannot be encoded.
    pub fn digest_info(&self) -> Result<Vec<u8>, Error> {
        Ok(DigestInfo {
            digest_algorithm: self.digest_algorithm()?.identifier_with_null(),
            digest: OctetString::new(self.digest()?)?,
        }
        .to_der()?)
    }

    fn digest_algorithm(&self) -> Result<DigestAlgorithm, Error> {
        self.algorithm
            .digest_algorithm()
            .ok_or(Error::AlgorithmWithoutDigest {
                algorithm: self.algorithm,
            })
    }
}

/// Phase 2 of any format, so one function can drive the key for each (ADR-0002).
pub trait Pending {
    /// What phase 2 returns.
    type Output;

    /// The data to sign, one signature value each.
    fn data_to_sign(&self) -> &[DataToSign];

    /// Phase 2: the signature with the values, matched by position.
    ///
    /// # Errors
    /// Those of the format's own `complete`.
    fn complete(self, values: &[SignatureValue]) -> Result<Self::Output, Error>;
}

/// A signature value the caller's key produced over a [`DataToSign`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureValue(Vec<u8>);

impl SignatureValue {
    /// The value as the key returned it.
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl From<Vec<u8>> for SignatureValue {
    fn from(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }
}

/// An Ed25519 signature: `R ‖ S` (RFC 8032, section 5.1.6).
const ED25519_LEN: usize = 64;

/// What phase 2 expects of the signature value.
#[derive(Debug, Clone, Copy)]
pub(crate) enum ValueShape {
    Rsa { modulus_len: usize },
    Ecdsa { order_len: usize },
    Ed25519,
}

impl ValueShape {
    /// A value of the longest encoding the shape allows.
    pub(crate) fn longest(self) -> Result<SignatureValue, Error> {
        match self {
            Self::Rsa { modulus_len } => Ok(SignatureValue::new(vec![0xff; modulus_len])),
            Self::Ecdsa { order_len } => Ok(SignatureValue::new(ecdsa::longest(order_len)?)),
            Self::Ed25519 => Ok(SignatureValue::new(vec![0xff; ED25519_LEN])),
        }
    }

    pub(crate) fn check(self, value: &SignatureValue) -> Result<(), Error> {
        let actual = value.as_bytes().len();
        match self {
            Self::Rsa { modulus_len } if actual != modulus_len => {
                Err(Error::SignatureValueLength {
                    expected: modulus_len,
                    actual,
                })
            }
            Self::Ed25519 if actual != ED25519_LEN => Err(Error::SignatureValueLength {
                expected: ED25519_LEN,
                actual,
            }),
            Self::Rsa { .. } | Self::Ed25519 => Ok(()),
            Self::Ecdsa { order_len } => ecdsa::check(value.as_bytes(), order_len),
        }
    }
}

/// The shape of the values `certificate` gives under `algorithm`.
pub(crate) fn value_shape(
    certificate: &Certificate,
    algorithm: SignatureAlgorithm,
) -> Result<ValueShape, Error> {
    match (algorithm, certificate.public_key()?) {
        (
            SignatureAlgorithm::RsaPkcs1v15(_) | SignatureAlgorithm::RsaPss(_),
            PublicKey::Rsa { modulus_len },
        ) => Ok(ValueShape::Rsa { modulus_len }),
        (SignatureAlgorithm::Ecdsa(_), PublicKey::Ec { curve }) => Ok(ValueShape::Ecdsa {
            order_len: curve.order_len(),
        }),
        (SignatureAlgorithm::Ed25519, PublicKey::Ed25519) => Ok(ValueShape::Ed25519),
        (SignatureAlgorithm::Ecdsa(_), PublicKey::UnsupportedCurve(curve)) => {
            Err(Error::UnsupportedCurve { curve })
        }
        (_, key) => Err(Error::AlgorithmMismatch {
            algorithm,
            key: key.name(),
        }),
    }
}
