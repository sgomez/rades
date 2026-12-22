//! Why a time-stamp response is rejected.

use std::fmt;

use crate::DigestAlgorithm;

/// Why rades rejected a time-stamp response or its token.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum TimeStampError {
    /// The TSA refused to stamp.
    Refused {
        /// The `PKIStatus`.
        status: u32,
        /// The TSA's text and the names of the failures it reports.
        reason: String,
    },
    /// The bytes are not an RFC 3161 time-stamp response.
    Malformed(String),
    /// A time-stamp token is not a `SignedData` over a `TSTInfo`.
    NotToken {
        /// The object identifier of the content it has.
        content_type: String,
    },
    /// A time-stamp token does not have exactly one signer.
    SignerCount {
        /// Signers in the token.
        actual: usize,
    },
    /// A time stamp covers a digest of another algorithm than the request's.
    DigestAlgorithmMismatch {
        /// The algorithm of the request.
        expected: DigestAlgorithm,
        /// The object identifier of the algorithm in the token.
        actual: String,
    },
    /// A time stamp covers another digest than the request's.
    ImprintMismatch,
    /// A time stamp does not have the nonce of the request.
    NonceMismatch,
    /// A time stamp was issued under another policy than the requested one.
    PolicyMismatch {
        /// The object identifier of the requested policy.
        expected: String,
        /// The object identifier of the policy in the token.
        actual: String,
    },
    /// A time-stamp token does not embed its signer's certificate.
    MissingCertificate,
    /// A time-stamp token does not have the signing-certificate attribute.
    MissingSigningCertificate,
    /// The signing-certificate attribute of a time-stamp token names another certificate.
    SigningCertificateMismatch,
    /// The signing-certificate attribute has a hash rades does not sign with, and no issuer and serial.
    UnsupportedCertificateHash {
        /// The object identifier of the hash algorithm.
        algorithm: String,
    },
}

impl fmt::Display for TimeStampError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused { status, reason } => {
                write!(f, "time stamp refused with status {status}")?;
                if reason.is_empty() {
                    Ok(())
                } else {
                    write!(f, ": {reason}")
                }
            }
            Self::Malformed(reason) => write!(f, "malformed time stamp: {reason}"),
            Self::NotToken { content_type } => write!(
                f,
                "content type {content_type} is not that of a time-stamp token"
            ),
            Self::SignerCount { actual } => {
                write!(f, "time-stamp token has {actual} signers, expected 1")
            }
            Self::DigestAlgorithmMismatch { expected, actual } => write!(
                f,
                "time stamp covers a digest of algorithm {actual}, expected {expected}"
            ),
            Self::ImprintMismatch => f.write_str("time stamp covers another digest"),
            Self::NonceMismatch => f.write_str("time stamp does not have the nonce of the request"),
            Self::PolicyMismatch { expected, actual } => write!(
                f,
                "time stamp is under policy {actual}, expected {expected}"
            ),
            Self::MissingCertificate => {
                f.write_str("time-stamp token does not embed its signer's certificate")
            }
            Self::MissingSigningCertificate => {
                f.write_str("time-stamp token has no signing-certificate attribute")
            }
            Self::SigningCertificateMismatch => f.write_str(
                "signing-certificate attribute of the time stamp names another certificate",
            ),
            Self::UnsupportedCertificateHash { algorithm } => write!(
                f,
                "signing-certificate attribute of the time stamp has an unsupported hash {algorithm}"
            ),
        }
    }
}

impl std::error::Error for TimeStampError {}
