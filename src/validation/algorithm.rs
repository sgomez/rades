//! The signature algorithm of a signature as read, which may be one rades does not verify.

use std::fmt::Display;

use der::asn1::ObjectIdentifier;
use der::{Decode, Sequence};
use x509_cert::spki::AlgorithmIdentifierOwned;

use super::HashFunction;
use super::verify::{Scheme, rsa_key_size};
use crate::algorithm::{ID_MGF1, ID_RSASSA_PSS};
use crate::certificate::{Curve, PublicKey, RSA_ENCRYPTION};
use crate::{Certificate, DigestAlgorithm, SignatureAlgorithm};

const ID_SHA1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.14.3.2.26");
const SHA1_WITH_RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.5");
const SHA224_WITH_RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.14");
const ECDSA_WITH_SHA1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.1");
const ECDSA_WITH_SHA224: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.1");
/// `trailerFieldBC`, the only one RFC 8017 defines.
const TRAILER_FIELD: u32 = 1;
const DEFAULT_SALT_LENGTH: u32 = 20;

/// `RSASSA-PSS-params` (RFC 4055) with its defaults left out, which are those of SHA-1.
#[derive(Sequence)]
struct PssParams {
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT", optional = "true")]
    hash: Option<AlgorithmIdentifierOwned>,
    #[asn1(context_specific = "1", tag_mode = "EXPLICIT", optional = "true")]
    mask_gen: Option<AlgorithmIdentifierOwned>,
    #[asn1(context_specific = "2", tag_mode = "EXPLICIT", optional = "true")]
    salt_length: Option<u32>,
    #[asn1(context_specific = "3", tag_mode = "EXPLICIT", optional = "true")]
    trailer_field: Option<u32>,
}

/// The signature algorithm as the signature names it, and its key as the signing certificate has
/// it; not the algorithms rades creates with, which are those of
/// [`SignatureAlgorithm`](crate::SignatureAlgorithm).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReadAlgorithm {
    /// RSASSA-PKCS1-v1_5 (RFC 8017).
    RsaPkcs1v15 {
        /// The hash of the signed bytes.
        digest: HashFunction,
        /// The length of the modulus in bits, `None` without the certificate or an RSA key in it.
        key_size: Option<usize>,
    },
    /// RSASSA-PSS (RFC 8017).
    RsaPss {
        /// The hash of the signed bytes and of the mask.
        digest: HashFunction,
        /// The length of the modulus in bits, `None` without the certificate or an RSA key in it.
        key_size: Option<usize>,
    },
    /// ECDSA (FIPS 186-5).
    Ecdsa {
        /// The hash of the signed bytes.
        digest: HashFunction,
        /// The curve of the key, `None` without the certificate or an EC key in it.
        curve: Option<EllipticCurve>,
    },
    /// An algorithm, hash or curve rades does not verify, as its object identifier or, in a
    /// JWS, its `alg`, empty if it has none.
    Unsupported(String),
}

/// An elliptic curve rades verifies on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum EllipticCurve {
    /// P-256 (SP 800-186).
    P256,
    /// P-384 (SP 800-186).
    P384,
    /// P-521 (SP 800-186).
    P521,
}

impl From<Curve> for EllipticCurve {
    fn from(curve: Curve) -> Self {
        match curve {
            Curve::P256 => Self::P256,
            Curve::P384 => Self::P384,
            Curve::P521 => Self::P521,
        }
    }
}

impl ReadAlgorithm {
    /// Joins the scheme, or what rades does not compute of it, with the key of `certificate`.
    pub(crate) fn new(
        scheme: Result<Scheme, impl Display>,
        certificate: Option<&Certificate>,
    ) -> Self {
        let key_size = certificate.and_then(rsa_key_size);
        match scheme {
            Ok(Scheme::RsaPkcs1v15(digest)) => Self::RsaPkcs1v15 { digest, key_size },
            Ok(Scheme::RsaPss { digest, .. }) => Self::RsaPss { digest, key_size },
            Ok(Scheme::Ecdsa(digest)) => match certificate.map(Certificate::public_key) {
                Some(Ok(PublicKey::UnsupportedCurve(curve))) => Self::Unsupported(curve),
                Some(Ok(PublicKey::Ec { curve })) => Self::Ecdsa {
                    digest,
                    curve: Some(curve.into()),
                },
                _ => Self::Ecdsa {
                    digest,
                    curve: None,
                },
            },
            Err(oid) => Self::Unsupported(oid.to_string()),
        }
    }
}

/// The scheme of the signature algorithm `oid`, or the identifier of what rades does not compute.
/// `digest` is the hash a bare `rsaEncryption` leaves to the signer's digest algorithm.
pub(crate) fn signature_scheme(
    oid: ObjectIdentifier,
    parameters: Option<&[u8]>,
    digest: Option<ObjectIdentifier>,
) -> Result<Scheme, ObjectIdentifier> {
    if oid == RSA_ENCRYPTION {
        return hash_function(digest.ok_or(oid)?).map(Scheme::RsaPkcs1v15);
    }
    if oid == ID_RSASSA_PSS {
        return pss(parameters.unwrap_or_default());
    }
    match oid {
        SHA1_WITH_RSA => return Ok(Scheme::RsaPkcs1v15(HashFunction::Sha1)),
        SHA224_WITH_RSA => return Ok(Scheme::RsaPkcs1v15(HashFunction::Sha224)),
        ECDSA_WITH_SHA1 => return Ok(Scheme::Ecdsa(HashFunction::Sha1)),
        ECDSA_WITH_SHA224 => return Ok(Scheme::Ecdsa(HashFunction::Sha224)),
        _ => {}
    }
    let names = |algorithm: SignatureAlgorithm| algorithm.identifier().is_ok_and(|i| i.oid == oid);
    DigestAlgorithm::ALL
        .into_iter()
        .find_map(|digest| {
            if names(SignatureAlgorithm::RsaPkcs1v15(digest)) {
                Some(Scheme::RsaPkcs1v15(digest.into()))
            } else if names(SignatureAlgorithm::Ecdsa(digest)) {
                Some(Scheme::Ecdsa(digest.into()))
            } else {
                None
            }
        })
        .ok_or(oid)
}

fn pss(parameters: &[u8]) -> Result<Scheme, ObjectIdentifier> {
    let params = PssParams::from_der(parameters).map_err(|_| ID_RSASSA_PSS)?;
    let hash = params.hash.map_or(ID_SHA1, |hash| hash.oid);
    let mask_hash = match params.mask_gen {
        None => ID_SHA1,
        Some(mask_gen) if mask_gen.oid == ID_MGF1 => mask_gen
            .parameters
            .and_then(|p| p.decode_as::<AlgorithmIdentifierOwned>().ok())
            .map(|hash| hash.oid)
            .ok_or(ID_MGF1)?,
        Some(mask_gen) => return Err(mask_gen.oid),
    };
    let digest = hash_function(hash)?;
    // The `rsa` crate masks with the hash of the message only.
    if mask_hash != hash {
        return Err(mask_hash);
    }
    if params.trailer_field.unwrap_or(TRAILER_FIELD) != TRAILER_FIELD {
        return Err(ID_RSASSA_PSS);
    }
    let salt_len = params.salt_length.unwrap_or(DEFAULT_SALT_LENGTH);
    Ok(Scheme::RsaPss {
        digest,
        salt_len: usize::try_from(salt_len).map_err(|_| ID_RSASSA_PSS)?,
    })
}

fn hash_function(oid: ObjectIdentifier) -> Result<HashFunction, ObjectIdentifier> {
    HashFunction::from_oid(oid).ok_or(oid)
}
