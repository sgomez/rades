//! Cryptographic verification of a signature value with the key of a certificate.

use der::Encode;
use der::asn1::{ObjectIdentifier, OctetString};
use ecdsa::signature::hazmat::PrehashVerifier;
use rsa::pkcs1::RsaPublicKeyRef;
use rsa::pkcs8::DecodePublicKey;
use rsa::{BoxedUint, Pkcs1v15Sign, Pss};
use x509_cert::spki::AlgorithmIdentifierOwned;

use crate::certificate::{Curve, PublicKey};
use crate::cms::DigestInfo;
use crate::{Certificate, DigestAlgorithm};

/// The RSA moduli verified, in bits.
const RSA_SIZES: std::ops::RangeInclusive<usize> = 512..=8192;

/// How a signature value was made.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Scheme {
    RsaPkcs1v15(DigestAlgorithm),
    RsaPss {
        digest: DigestAlgorithm,
        salt_len: usize,
    },
    /// The value is a DER `ECDSA-Sig-Value`.
    Ecdsa(DigestAlgorithm),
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
    message: &[u8],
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
                let hash = digest.digest(message);
                // Some signers leave out the NULL parameters of the `DigestInfo`.
                let verified = pkcs1v15(&key, digest.identifier_with_null(), &hash, value)
                    || pkcs1v15(&key, digest.identifier(), &hash, value);
                verified.into()
            })
        }
        (Scheme::RsaPss { digest, salt_len }, PublicKey::Rsa { .. }) => rsa_key(certificate)
            .map_or(unreadable, |key| {
                pss(&key, digest, salt_len, &digest.digest(message), value).into()
            }),
        (Scheme::Ecdsa(digest), PublicKey::Ec { curve }) => {
            let hash = digest.digest(message);
            spki.to_der()
                .ok()
                .and_then(|spki| ecdsa(curve, &spki, &hash, value))
                .map_or(unreadable, Verification::from)
        }
        (Scheme::Ecdsa(_), PublicKey::UnsupportedCurve(curve)) => {
            ObjectIdentifier::new(&curve).map_or(unreadable, Verification::Unsupported)
        }
        // The value cannot come from a key of another type.
        _ => Verification::Failed,
    }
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
    digest: DigestAlgorithm,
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
        DigestAlgorithm::Sha256 => with!(sha2::Sha256),
        DigestAlgorithm::Sha384 => with!(sha2::Sha384),
        DigestAlgorithm::Sha512 => with!(sha2::Sha512),
        DigestAlgorithm::Sha3_256 => with!(sha3::Sha3_256),
        DigestAlgorithm::Sha3_384 => with!(sha3::Sha3_384),
        DigestAlgorithm::Sha3_512 => with!(sha3::Sha3_512),
    }
    .is_ok()
}

/// `None` if the key cannot be read.
fn ecdsa(curve: Curve, spki: &[u8], hash: &[u8], value: &[u8]) -> Option<bool> {
    macro_rules! on {
        ($curve:ident) => {{
            let key = $curve::ecdsa::VerifyingKey::from_public_key_der(spki).ok()?;
            $curve::ecdsa::Signature::from_der(value)
                .is_ok_and(|signature| key.verify_prehash(hash, &signature).is_ok())
        }};
    }
    Some(match curve {
        Curve::P256 => on!(p256),
        Curve::P384 => on!(p384),
        Curve::P521 => on!(p521),
    })
}
