//! The sub-indications of EN 319 102-1.

use std::fmt;

/// A sub-indication of EN 319 102-1 (Table 6); it displays as the standard names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SubIndication {
    /// `FORMAT_FAILURE`.
    FormatFailure,
    /// `HASH_FAILURE`.
    HashFailure,
    /// `SIG_CRYPTO_FAILURE`.
    SigCryptoFailure,
    /// `REVOKED`.
    Revoked,
    /// `EXPIRED`.
    Expired,
    /// `NOT_YET_VALID`.
    NotYetValid,
    /// `SIG_CONSTRAINTS_FAILURE`.
    SigConstraintsFailure,
    /// `CHAIN_CONSTRAINTS_FAILURE`.
    ChainConstraintsFailure,
    /// `CERTIFICATE_CHAIN_GENERAL_FAILURE`.
    CertificateChainGeneralFailure,
    /// `CRYPTO_CONSTRAINTS_FAILURE`.
    CryptoConstraintsFailure,
    /// `TIMESTAMP_ORDER_FAILURE`.
    TimestampOrderFailure,
    /// `NO_SIGNING_CERTIFICATE_FOUND`.
    NoSigningCertificateFound,
    /// `NO_CERTIFICATE_CHAIN_FOUND`.
    NoCertificateChainFound,
    /// `REVOKED_NO_POE`.
    RevokedNoPoe,
    /// `REVOKED_CA_NO_POE`.
    RevokedCaNoPoe,
    /// `OUT_OF_BOUNDS_NOT_REVOKED`.
    OutOfBoundsNotRevoked,
    /// `OUT_OF_BOUNDS_NO_POE`.
    OutOfBoundsNoPoe,
    /// `REVOCATION_OUT_OF_BOUNDS_NO_POE`.
    RevocationOutOfBoundsNoPoe,
    /// `CRYPTO_CONSTRAINTS_FAILURE_NO_POE`.
    CryptoConstraintsFailureNoPoe,
    /// `TRY_LATER`.
    TryLater,
    /// `SIGNED_DATA_NOT_FOUND`.
    SignedDataNotFound,
    /// `CUSTOM`: what kept rades from judging the signature has no sub-indication of its own.
    Custom,
}

impl fmt::Display for SubIndication {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::FormatFailure => "FORMAT_FAILURE",
            Self::HashFailure => "HASH_FAILURE",
            Self::SigCryptoFailure => "SIG_CRYPTO_FAILURE",
            Self::Revoked => "REVOKED",
            Self::Expired => "EXPIRED",
            Self::NotYetValid => "NOT_YET_VALID",
            Self::SigConstraintsFailure => "SIG_CONSTRAINTS_FAILURE",
            Self::ChainConstraintsFailure => "CHAIN_CONSTRAINTS_FAILURE",
            Self::CertificateChainGeneralFailure => "CERTIFICATE_CHAIN_GENERAL_FAILURE",
            Self::CryptoConstraintsFailure => "CRYPTO_CONSTRAINTS_FAILURE",
            Self::TimestampOrderFailure => "TIMESTAMP_ORDER_FAILURE",
            Self::NoSigningCertificateFound => "NO_SIGNING_CERTIFICATE_FOUND",
            Self::NoCertificateChainFound => "NO_CERTIFICATE_CHAIN_FOUND",
            Self::RevokedNoPoe => "REVOKED_NO_POE",
            Self::RevokedCaNoPoe => "REVOKED_CA_NO_POE",
            Self::OutOfBoundsNotRevoked => "OUT_OF_BOUNDS_NOT_REVOKED",
            Self::OutOfBoundsNoPoe => "OUT_OF_BOUNDS_NO_POE",
            Self::RevocationOutOfBoundsNoPoe => "REVOCATION_OUT_OF_BOUNDS_NO_POE",
            Self::CryptoConstraintsFailureNoPoe => "CRYPTO_CONSTRAINTS_FAILURE_NO_POE",
            Self::TryLater => "TRY_LATER",
            Self::SignedDataNotFound => "SIGNED_DATA_NOT_FOUND",
            Self::Custom => "CUSTOM",
        })
    }
}
