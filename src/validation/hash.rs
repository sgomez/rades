//! The hash functions rades computes to verify, which are more than it signs with.

use std::fmt;

use der::asn1::{Any, Null, ObjectIdentifier};
use sha2::Digest as _;
use x509_cert::spki::AlgorithmIdentifierOwned;

use crate::DigestAlgorithm;

/// A hash function rades verifies with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HashFunction {
    /// SHA-1 (FIPS 180-4).
    Sha1,
    /// SHA-224 (FIPS 180-4).
    Sha224,
    /// SHA-256 (FIPS 180-4).
    Sha256,
    /// SHA-384 (FIPS 180-4).
    Sha384,
    /// SHA-512 (FIPS 180-4).
    Sha512,
    /// SHA3-256 (FIPS 202).
    Sha3_256,
    /// SHA3-384 (FIPS 202).
    Sha3_384,
    /// SHA3-512 (FIPS 202).
    Sha3_512,
}

impl HashFunction {
    pub(super) const ALL: [Self; 8] = [
        Self::Sha1,
        Self::Sha224,
        Self::Sha256,
        Self::Sha384,
        Self::Sha512,
        Self::Sha3_256,
        Self::Sha3_384,
        Self::Sha3_512,
    ];

    pub(crate) fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha1 => sha1::Sha1::digest(data).to_vec(),
            Self::Sha224 => sha2::Sha224::digest(data).to_vec(),
            Self::Sha256 => DigestAlgorithm::Sha256.digest(data),
            Self::Sha384 => DigestAlgorithm::Sha384.digest(data),
            Self::Sha512 => DigestAlgorithm::Sha512.digest(data),
            Self::Sha3_256 => DigestAlgorithm::Sha3_256.digest(data),
            Self::Sha3_384 => DigestAlgorithm::Sha3_384.digest(data),
            Self::Sha3_512 => DigestAlgorithm::Sha3_512.digest(data),
        }
    }

    /// The digest of `parts` one after the other, or the error of the first that has one.
    pub(crate) fn digest_parts<E>(
        self,
        parts: impl Iterator<Item = Result<Vec<u8>, E>>,
    ) -> Result<Vec<u8>, E> {
        match self {
            Self::Sha1 => digest_parts::<sha1::Sha1, E>(parts),
            Self::Sha224 => digest_parts::<sha2::Sha224, E>(parts),
            Self::Sha256 => digest_parts::<sha2::Sha256, E>(parts),
            Self::Sha384 => digest_parts::<sha2::Sha384, E>(parts),
            Self::Sha512 => digest_parts::<sha2::Sha512, E>(parts),
            Self::Sha3_256 => digest_parts::<sha3::Sha3_256, E>(parts),
            Self::Sha3_384 => digest_parts::<sha3::Sha3_384, E>(parts),
            Self::Sha3_512 => digest_parts::<sha3::Sha3_512, E>(parts),
        }
    }

    pub(crate) fn from_oid(oid: ObjectIdentifier) -> Option<Self> {
        Self::ALL.into_iter().find(|hash| hash.oid() == oid)
    }

    fn oid(self) -> ObjectIdentifier {
        match self {
            Self::Sha1 => ObjectIdentifier::new_unwrap("1.3.14.3.2.26"),
            Self::Sha224 => ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.4"),
            Self::Sha256 => DigestAlgorithm::Sha256.oid(),
            Self::Sha384 => DigestAlgorithm::Sha384.oid(),
            Self::Sha512 => DigestAlgorithm::Sha512.oid(),
            Self::Sha3_256 => DigestAlgorithm::Sha3_256.oid(),
            Self::Sha3_384 => DigestAlgorithm::Sha3_384.oid(),
            Self::Sha3_512 => DigestAlgorithm::Sha3_512.oid(),
        }
    }

    pub(super) fn identifier(self) -> AlgorithmIdentifierOwned {
        AlgorithmIdentifierOwned {
            oid: self.oid(),
            parameters: None,
        }
    }

    pub(super) fn identifier_with_null(self) -> AlgorithmIdentifierOwned {
        AlgorithmIdentifierOwned {
            oid: self.oid(),
            parameters: Some(Any::from(Null)),
        }
    }
}

fn digest_parts<D: sha2::Digest, E>(
    mut parts: impl Iterator<Item = Result<Vec<u8>, E>>,
) -> Result<Vec<u8>, E> {
    let digest = parts.try_fold(D::new(), |digest, part| {
        part.map(|p| digest.chain_update(p))
    })?;
    Ok(digest.finalize().to_vec())
}

impl From<DigestAlgorithm> for HashFunction {
    fn from(digest: DigestAlgorithm) -> Self {
        match digest {
            DigestAlgorithm::Sha1 => Self::Sha1,
            DigestAlgorithm::Sha256 => Self::Sha256,
            DigestAlgorithm::Sha384 => Self::Sha384,
            DigestAlgorithm::Sha512 => Self::Sha512,
            DigestAlgorithm::Sha3_256 => Self::Sha3_256,
            DigestAlgorithm::Sha3_384 => Self::Sha3_384,
            DigestAlgorithm::Sha3_512 => Self::Sha3_512,
        }
    }
}

impl fmt::Display for HashFunction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Sha1 => "SHA-1",
            Self::Sha224 => "SHA-224",
            Self::Sha256 => "SHA-256",
            Self::Sha384 => "SHA-384",
            Self::Sha512 => "SHA-512",
            Self::Sha3_256 => "SHA3-256",
            Self::Sha3_384 => "SHA3-384",
            Self::Sha3_512 => "SHA3-512",
        })
    }
}
