//! Cryptographic verification of a signature value with the key of a certificate.

use der::Encode;
use der::asn1::{ObjectIdentifier, OctetString};
use ecdsa::signature::hazmat::PrehashVerifier;
use ed25519_dalek::Verifier as _;
use rsa::pkcs1::RsaPublicKeyRef;
use rsa::pkcs8::DecodePublicKey;
use rsa::{BoxedUint, Pkcs1v15Sign, Pss};
use x509_cert::spki::AlgorithmIdentifierOwned;

use super::{Digested, EllipticCurve, HashFunction};
use crate::Certificate;
use crate::certificate::{PublicKey, RSA_ENCRYPTION};
use crate::cms::DigestInfo;

/// The RSA moduli verified, in bits.
pub(super) const RSA_SIZES: std::ops::RangeInclusive<usize> = 512..=8192;

/// How a signature value was made.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Scheme {
    RsaPkcs1v15(HashFunction),
    RsaPss {
        digest: HashFunction,
        salt_len: usize,
    },
    /// The value is a DER `ECDSA-Sig-Value`.
    Ecdsa(HashFunction),
    /// Over the message itself, with no digest of the caller's.
    Ed25519,
}

/// The outcome of a check that was done, or what rades does not compute of one that was not.
pub(crate) enum Verification {
    Verified,
    Failed,
    Unsupported(ObjectIdentifier),
}

impl From<bool> for Verification {
    fn from(verified: bool) -> Self {
        if verified {
            Self::Verified
        } else {
            Self::Failed
        }
    }
}

/// Verifies `value` over `message` with the key of `certificate`.
pub(crate) fn verify(
    certificate: &Certificate,
    scheme: Scheme,
    message: &Digested<'_>,
    value: &[u8],
) -> Verification {
    let spki = certificate
        .inner()
        .tbs_certificate()
        .subject_public_key_info();
    let unreadable = Verification::Unsupported(spki.algorithm.oid);
    let Ok(key) = certificate.public_key() else {
        return unreadable;
    };
    match (scheme, key) {
        (_, PublicKey::Other(oid)) => Verification::Unsupported(oid),
        (Scheme::RsaPkcs1v15(digest), PublicKey::Rsa { .. }) => {
            rsa_key(certificate).map_or(unreadable, |key| {
                let hash = message.digest(digest);
                // Some signers leave out the NULL parameters of the `DigestInfo`.
                let verified = pkcs1v15(&key, digest.identifier_with_null(), hash, value)
                    || pkcs1v15(&key, digest.identifier(), hash, value);
                verified.into()
            })
        }
        (Scheme::RsaPss { digest, salt_len }, PublicKey::Rsa { .. }) => rsa_key(certificate)
            .map_or(unreadable, |key| {
                pss(&key, digest, salt_len, message.digest(digest), value).into()
            }),
        (Scheme::Ecdsa(digest), key) => match EllipticCurve::of(key) {
            Some(Ok(curve)) => {
                let hash = message.digest(digest);
                spki.to_der()
                    .ok()
                    .and_then(|spki| ecdsa(curve, &spki, hash, value))
                    .map_or(unreadable, Verification::from)
            }
            Some(Err(curve)) => {
                ObjectIdentifier::new(&curve).map_or(unreadable, Verification::Unsupported)
            }
            None => Verification::Failed,
        },
        (Scheme::Ed25519, PublicKey::Ed25519) => {
            ed25519_key(certificate).map_or(unreadable, |key| {
                // Not `verify_strict`, which refuses what DSS accepts.
                ed25519_dalek::Signature::from_slice(value)
                    .is_ok_and(|signature| key.verify(message.octets(), &signature).is_ok())
                    .into()
            })
        }
        // The value cannot come from a key of another type.
        _ => Verification::Failed,
    }
}

/// Whether `certificate` has an Ed25519 key of small order.
pub(super) fn has_weak_key(certificate: &Certificate) -> bool {
    ed25519_key(certificate).is_some_and(|key| key.is_weak())
}

/// `None` for another key, or one that cannot be read.
fn ed25519_key(certificate: &Certificate) -> Option<ed25519_dalek::VerifyingKey> {
    let spki = certificate
        .inner()
        .tbs_certificate()
        .subject_public_key_info();
    ed25519_dalek::VerifyingKey::from_public_key_der(&spki.to_der().ok()?).ok()
}

/// The length in bits of the modulus of an RSA key, `None` for another key.
pub(super) fn rsa_key_size(certificate: &Certificate) -> Option<usize> {
    let spki = certificate
        .inner()
        .tbs_certificate()
        .subject_public_key_info();
    if spki.algorithm.oid != RSA_ENCRYPTION {
        return None;
    }
    let key = RsaPublicKeyRef::try_from(spki.subject_public_key.as_bytes()?).ok()?;
    let modulus = key.modulus.as_bytes();
    let leading_zeros = usize::try_from(modulus.first()?.leading_zeros()).ok()?;
    Some(modulus.len() * 8 - leading_zeros)
}

fn rsa_key(certificate: &Certificate) -> Option<rsa::PublicKey> {
    let spki = certificate
        .inner()
        .tbs_certificate()
        .subject_public_key_info();
    let key = RsaPublicKeyRef::try_from(spki.subject_public_key.as_bytes()?).ok()?;
    let uint = |bytes: &[u8]| {
        let bits = u32::try_from(bytes.len() * 8).ok()?;
        BoxedUint::from_be_slice(bytes, bits).ok()
    };
    let modulus = uint(key.modulus.as_bytes())?;
    let exponent = uint(key.public_exponent.as_bytes())?;
    rsa::PublicKey::new_with_size_limits(modulus, exponent, RSA_SIZES).ok()
}

fn pkcs1v15(
    key: &rsa::PublicKey,
    digest_algorithm: AlgorithmIdentifierOwned,
    hash: &[u8],
    value: &[u8],
) -> bool {
    OctetString::new(hash)
        .and_then(|digest| {
            DigestInfo {
                digest_algorithm,
                digest,
            }
            .to_der()
        })
        .is_ok_and(|info| {
            key.verify(Pkcs1v15Sign::new_unprefixed(), &info, value)
                .is_ok()
        })
}

fn pss(
    key: &rsa::PublicKey,
    digest: HashFunction,
    salt_len: usize,
    hash: &[u8],
    value: &[u8],
) -> bool {
    macro_rules! with {
        ($hash:ty) => {
            key.verify(Pss::<$hash>::new_with_salt(salt_len), hash, value)
        };
    }
    match digest {
        HashFunction::Sha1 => with!(sha1::Sha1),
        HashFunction::Sha224 => with!(sha2::Sha224),
        HashFunction::Sha256 => with!(sha2::Sha256),
        HashFunction::Sha384 => with!(sha2::Sha384),
        HashFunction::Sha512 => with!(sha2::Sha512),
        HashFunction::Sha3_256 => with!(sha3::Sha3_256),
        HashFunction::Sha3_384 => with!(sha3::Sha3_384),
        HashFunction::Sha3_512 => with!(sha3::Sha3_512),
    }
    .is_ok()
}

/// `None` if the key cannot be read.
fn ecdsa(curve: EllipticCurve, spki: &[u8], hash: &[u8], value: &[u8]) -> Option<bool> {
    macro_rules! on {
        ($curve:ty) => {{
            let key = ecdsa::VerifyingKey::<$curve>::from_public_key_der(spki).ok()?;
            ecdsa::Signature::<$curve>::from_der(value)
                .is_ok_and(|signature| key.verify_prehash(hash, &signature).is_ok())
        }};
    }
    Some(match curve {
        EllipticCurve::P256 => on!(p256::NistP256),
        EllipticCurve::P384 => on!(p384::NistP384),
        EllipticCurve::P521 => on!(p521::NistP521),
        EllipticCurve::BrainpoolP256r1 => on!(bp256::BrainpoolP256r1),
        EllipticCurve::BrainpoolP384r1 => on!(bp384::BrainpoolP384r1),
    })
}
