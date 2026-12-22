//! Digest and signature algorithms shared by every format.

use std::fmt;

use der::Sequence;
use der::asn1::{Any, Null, ObjectIdentifier};
use x509_cert::spki::AlgorithmIdentifierOwned;

use crate::Error;
use crate::validation::has_end_date;

/// Digest algorithm of a signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DigestAlgorithm {
    /// SHA-1 (FIPS 180-4), past its end date: creation takes it only from a legacy list.
    Sha1,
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

impl DigestAlgorithm {
    pub(crate) const ALL: [Self; 6] = [
        Self::Sha256,
        Self::Sha384,
        Self::Sha512,
        Self::Sha3_256,
        Self::Sha3_384,
        Self::Sha3_512,
    ];

    /// Fails on a digest with an end date that `legacy` does not list. Creation does not go by
    /// the claimed signing time, which would let a backdated one choose SHA-1.
    pub(crate) fn check_creation(self, legacy: &[Self]) -> Result<(), Error> {
        if has_end_date(self.into()) && !legacy.contains(&self) {
            return Err(Error::LegacyDigestAlgorithm { algorithm: self });
        }
        Ok(())
    }

    pub(crate) fn digest(self, data: &[u8]) -> Vec<u8> {
        self.digest_parts(&[data])
    }

    /// The digest of `parts` one after another.
    pub(crate) fn digest_parts(self, parts: &[&[u8]]) -> Vec<u8> {
        fn hash<D: sha2::Digest>(parts: &[&[u8]]) -> Vec<u8> {
            let hasher = parts.iter().fold(D::new(), D::chain_update);
            hasher.finalize().to_vec()
        }
        match self {
            Self::Sha1 => hash::<sha1::Sha1>(parts),
            Self::Sha256 => hash::<sha2::Sha256>(parts),
            Self::Sha384 => hash::<sha2::Sha384>(parts),
            Self::Sha512 => hash::<sha2::Sha512>(parts),
            Self::Sha3_256 => hash::<sha3::Sha3_256>(parts),
            Self::Sha3_384 => hash::<sha3::Sha3_384>(parts),
            Self::Sha3_512 => hash::<sha3::Sha3_512>(parts),
        }
    }

    pub(crate) fn output_len(self) -> usize {
        match self {
            Self::Sha1 => 20,
            Self::Sha256 | Self::Sha3_256 => 32,
            Self::Sha384 | Self::Sha3_384 => 48,
            Self::Sha512 | Self::Sha3_512 => 64,
        }
    }

    /// Fails if `digest` is not as long as the algorithm's output.
    pub(crate) fn check_length(self, digest: &[u8]) -> Result<(), Error> {
        if digest.len() == self.output_len() {
            Ok(())
        } else {
            Err(Error::DigestLength {
                algorithm: self,
                expected: self.output_len(),
                actual: digest.len(),
            })
        }
    }

    pub(crate) fn oid(self) -> ObjectIdentifier {
        ObjectIdentifier::new_unwrap(match self {
            Self::Sha1 => "1.3.14.3.2.26",
            Self::Sha256 => "2.16.840.1.101.3.4.2.1",
            Self::Sha384 => "2.16.840.1.101.3.4.2.2",
            Self::Sha512 => "2.16.840.1.101.3.4.2.3",
            Self::Sha3_256 => "2.16.840.1.101.3.4.2.8",
            Self::Sha3_384 => "2.16.840.1.101.3.4.2.9",
            Self::Sha3_512 => "2.16.840.1.101.3.4.2.10",
        })
    }

    /// Identifier with absent parameters, as RFC 5754 asks for CMS.
    pub(crate) fn identifier(self) -> AlgorithmIdentifierOwned {
        AlgorithmIdentifierOwned {
            oid: self.oid(),
            parameters: None,
        }
    }

    /// Identifier with NULL parameters, as the PKCS#1 `DigestInfo` encodes it.
    pub(crate) fn identifier_with_null(self) -> AlgorithmIdentifierOwned {
        AlgorithmIdentifierOwned {
            oid: self.oid(),
            parameters: Some(Any::from(Null)),
        }
    }
}

impl fmt::Display for DigestAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Sha1 => "SHA-1",
            Self::Sha256 => "SHA-256",
            Self::Sha384 => "SHA-384",
            Self::Sha512 => "SHA-512",
            Self::Sha3_256 => "SHA3-256",
            Self::Sha3_384 => "SHA3-384",
            Self::Sha3_512 => "SHA3-512",
        })
    }
}

/// Signature algorithm: a signature scheme with its digest algorithm, if it hashes with one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SignatureAlgorithm {
    /// RSASSA-PKCS1-v1_5 (RFC 8017).
    RsaPkcs1v15(DigestAlgorithm),
    /// RSASSA-PSS (RFC 8017), MGF1 with the same digest and a salt as long as the digest.
    RsaPss(DigestAlgorithm),
    /// ECDSA (FIPS 186-5) on P-256, P-384 or P-521, the signature as a DER `ECDSA-Sig-Value`.
    Ecdsa(DigestAlgorithm),
    /// Ed25519 (RFC 8032), which signs the message itself; only `JAdES` signs with it.
    Ed25519,
}

impl SignatureAlgorithm {
    /// The digest algorithm the scheme hashes with; none for Ed25519.
    #[must_use]
    pub fn digest_algorithm(self) -> Option<DigestAlgorithm> {
        match self {
            Self::RsaPkcs1v15(digest) | Self::RsaPss(digest) | Self::Ecdsa(digest) => Some(digest),
            Self::Ed25519 => None,
        }
    }

    /// The digest algorithm of a `format` that hashes with the scheme's.
    pub(crate) fn digest_in(self, format: &'static str) -> Result<DigestAlgorithm, Error> {
        self.digest_algorithm().ok_or(Error::AlgorithmNotInFormat {
            algorithm: self,
            format,
        })
    }

    pub(crate) fn identifier(self) -> Result<AlgorithmIdentifierOwned, Error> {
        match self {
            Self::RsaPkcs1v15(digest) => Ok(AlgorithmIdentifierOwned {
                oid: ObjectIdentifier::new_unwrap(match digest {
                    DigestAlgorithm::Sha1 => "1.2.840.113549.1.1.5",
                    DigestAlgorithm::Sha256 => "1.2.840.113549.1.1.11",
                    DigestAlgorithm::Sha384 => "1.2.840.113549.1.1.12",
                    DigestAlgorithm::Sha512 => "1.2.840.113549.1.1.13",
                    DigestAlgorithm::Sha3_256 => "2.16.840.1.101.3.4.3.14",
                    DigestAlgorithm::Sha3_384 => "2.16.840.1.101.3.4.3.15",
                    DigestAlgorithm::Sha3_512 => "2.16.840.1.101.3.4.3.16",
                }),
                parameters: Some(Any::from(Null)),
            }),
            Self::RsaPss(digest) => Ok(AlgorithmIdentifierOwned {
                oid: ID_RSASSA_PSS,
                parameters: Some(Any::encode_from(&pss_params(digest)?)?),
            }),
            Self::Ecdsa(digest) => Ok(AlgorithmIdentifierOwned {
                oid: ObjectIdentifier::new_unwrap(match digest {
                    DigestAlgorithm::Sha1 => "1.2.840.10045.4.1",
                    DigestAlgorithm::Sha256 => "1.2.840.10045.4.3.2",
                    DigestAlgorithm::Sha384 => "1.2.840.10045.4.3.3",
                    DigestAlgorithm::Sha512 => "1.2.840.10045.4.3.4",
                    DigestAlgorithm::Sha3_256 => "2.16.840.1.101.3.4.3.10",
                    DigestAlgorithm::Sha3_384 => "2.16.840.1.101.3.4.3.11",
                    DigestAlgorithm::Sha3_512 => "2.16.840.1.101.3.4.3.12",
                }),
                parameters: None,
            }),
            Self::Ed25519 => Ok(AlgorithmIdentifierOwned {
                oid: ID_ED25519,
                parameters: None,
            }),
        }
    }
}

/// DER leaves out the defaults, which are SHA-1, MGF1 with SHA-1 and a salt of 20 bytes.
fn pss_params(digest: DigestAlgorithm) -> Result<RsaPssParams, Error> {
    if digest == DigestAlgorithm::Sha1 {
        return Ok(RsaPssParams {
            hash_algorithm: None,
            mask_gen_algorithm: None,
            salt_length: None,
        });
    }
    let mask_gen_algorithm = AlgorithmIdentifierOwned {
        oid: ID_MGF1,
        parameters: Some(Any::encode_from(&digest.identifier_with_null())?),
    };
    let salt_length =
        u32::try_from(digest.output_len()).map_err(|e| Error::Encoding(e.to_string()))?;
    Ok(RsaPssParams {
        hash_algorithm: Some(digest.identifier_with_null()),
        mask_gen_algorithm: Some(mask_gen_algorithm),
        salt_length: Some(salt_length),
    })
}

/// `id-Ed25519` (RFC 8410), of the key and of the signature.
pub(crate) const ID_ED25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");

pub(crate) const ID_RSASSA_PSS: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.10");
pub(crate) const ID_MGF1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.8");

/// RFC 4055 `RSASSA-PSS-params`; hashes keep NULL parameters, as its section 2.1 asks, and the
/// trailer field its default.
#[derive(Sequence)]
struct RsaPssParams {
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT", optional = "true")]
    hash_algorithm: Option<AlgorithmIdentifierOwned>,
    #[asn1(context_specific = "1", tag_mode = "EXPLICIT", optional = "true")]
    mask_gen_algorithm: Option<AlgorithmIdentifierOwned>,
    #[asn1(context_specific = "2", tag_mode = "EXPLICIT", optional = "true")]
    salt_length: Option<u32>,
}

impl fmt::Display for SignatureAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RsaPkcs1v15(digest) => write!(f, "RSA PKCS#1 v1.5 with {digest}"),
            Self::RsaPss(digest) => write!(f, "RSA-PSS with {digest}"),
            Self::Ecdsa(digest) => write!(f, "ECDSA with {digest}"),
            Self::Ed25519 => f.write_str("Ed25519"),
        }
    }
}
