//! The signature algorithm of a signature as read, which may be one rades does not verify.

use std::fmt::Display;

use der::asn1::ObjectIdentifier;
use der::{Decode, Encode, Sequence};
use x509_cert::spki::AlgorithmIdentifierOwned;

use super::HashFunction;
use super::verify::{Scheme, rsa_key_size};
use crate::algorithm::{ID_ED25519, ID_MGF1, ID_RSASSA_PSS};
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
    /// Ed25519 (RFC 8032), which signs the bytes themselves; verified in a JWS only.
    Ed25519,
    /// An algorithm, hash or curve rades does not verify, as its object identifier or, in a
    /// JWS, its `alg` or, in XML, its URI, empty if it has none.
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
    /// brainpoolP256r1 (RFC 5639).
    BrainpoolP256r1,
    /// brainpoolP384r1 (RFC 5639).
    BrainpoolP384r1,
}

impl EllipticCurve {
    /// Length in bytes of the curve's order.
    pub(crate) fn order_len(self) -> usize {
        match self {
            Self::P256 | Self::BrainpoolP256r1 => 32,
            Self::P384 | Self::BrainpoolP384r1 => 48,
            Self::P521 => 66,
        }
    }

    /// The curve of an EC key, or the identifier of one rades does not verify on; `None` for
    /// another key.
    pub(crate) fn of(key: PublicKey) -> Option<Result<Self, String>> {
        match key {
            PublicKey::Ec { curve: Curve::P256 } => Some(Ok(Self::P256)),
            PublicKey::Ec { curve: Curve::P384 } => Some(Ok(Self::P384)),
            PublicKey::Ec { curve: Curve::P521 } => Some(Ok(Self::P521)),
            // Verified, though rades does not create on them.
            PublicKey::UnsupportedCurve(oid) => Some(match oid.as_str() {
                "1.3.36.3.3.2.8.1.1.7" => Ok(Self::BrainpoolP256r1),
                "1.3.36.3.3.2.8.1.1.11" => Ok(Self::BrainpoolP384r1),
                _ => Err(oid),
            }),
            _ => None,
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
            Ok(Scheme::Ecdsa(digest)) => {
                let key = certificate.and_then(|c| c.public_key().ok());
                match key.and_then(EllipticCurve::of).transpose() {
                    Ok(curve) => Self::Ecdsa { digest, curve },
                    Err(curve) => Self::Unsupported(curve),
                }
            }
            Ok(Scheme::Ed25519) => Self::Ed25519,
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

/// The scheme of the signature of its issuer on `certificate`, or the identifier of what rades does
/// not compute.
pub(super) fn certificate_scheme(certificate: &Certificate) -> Result<Scheme, ObjectIdentifier> {
    scheme_of(certificate.inner().signature_algorithm())
}

/// The scheme of a signature on a certificate or on revocation data.
pub(super) fn scheme_of(algorithm: &AlgorithmIdentifierOwned) -> Result<Scheme, ObjectIdentifier> {
    if algorithm.oid == ID_ED25519 {
        return Ok(Scheme::Ed25519);
    }
    let parameters = algorithm.parameters.as_ref();
    let parameters = parameters.and_then(|p| p.to_der().ok());
    signature_scheme(algorithm.oid, parameters.as_deref(), None)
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
