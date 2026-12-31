//! Until when TS 119 312 V2.1.1 (2026-06) holds each algorithm reliable.
//!
//! The dates are those of its main tables. Annex D gives one only where they are silent.

use std::fmt::Display;
use std::ops::RangeInclusive;
use std::time::Duration;

use der::DateTime;
use der::asn1::ObjectIdentifier;

use super::algorithm::certificate_scheme;
use super::verify::{RSA_SIZES, Scheme, has_weak_key, rsa_key_size};
use super::{FindingKind, HashFunction, Material};
use crate::Certificate;
use crate::certificate::RSA_ENCRYPTION;

const DAY: Duration = Duration::from_secs(86_400);

/// A last valid day: year, month and day.
type Date = (u16, u8, u8);

/// `None` for a hash function recommended with no end date.
fn hash_end_date(hash: HashFunction) -> Option<Date> {
    match hash {
        // Not in Table 1, so discontinued; Table D.1, row SHA-1: "< 2012-08-01".
        HashFunction::Sha1 => Some((2012, 7, 31)),
        // Table 1, row SHA-224: L[2028].
        HashFunction::Sha224 => Some((2028, 12, 31)),
        // Table 1, a row each: R.
        HashFunction::Sha256
        | HashFunction::Sha384
        | HashFunction::Sha512
        | HashFunction::Sha3_256
        | HashFunction::Sha3_384
        | HashFunction::Sha3_512 => None,
    }
}

/// Whether `hash` has an end date, past or to come.
pub(crate) fn has_end_date(hash: HashFunction) -> bool {
    hash_end_date(hash).is_some()
}

/// The sizes of RSA moduli in bits that are weak, always if they have no date.
const RSA_KEYS: [(RangeInclusive<usize>, Option<Date>); 3] = [
    // Not in Table 6.
    (512..=1023, None),
    // Not in Table 6, so discontinued; Table D.2, rows RSA 1 024 and 1 536 bits: "< 2019-10-01".
    (1024..=1899, Some((2019, 9, 30))),
    // Table 6, row "≥ 1 900 and < 3 000": 2026-12-31. The row "≥ 3 000" has no end date.
    (1900..=2999, Some((2026, 12, 31))),
];

/// The day at 00:00 UTC, since the Unix epoch.
fn since_epoch((year, month, day): Date) -> Option<Duration> {
    let date = DateTime::new(year, month, day, 0, 0, 0).ok()?;
    Some(date.unix_duration())
}

/// Whether an algorithm that is reliable until `end_date`, never if it has none, is weak at `at`.
pub(super) fn is_past(end_date: Option<Duration>, at: Duration) -> bool {
    end_date.is_none_or(|last_day| at >= last_day + DAY)
}

fn weak_hash(hash: HashFunction, material: Material, at: Duration) -> Option<FindingKind> {
    let end_date = Some(since_epoch(hash_end_date(hash)?)?);
    is_past(end_date, at).then(|| FindingKind::WeakAlgorithm {
        material,
        algorithm: hash.to_string(),
        key_size: None,
        end_date,
    })
}

fn weak_rsa_key(key_size: usize, material: Material, at: Duration) -> Option<FindingKind> {
    let (_, end_date) = RSA_KEYS
        .iter()
        .find(|(sizes, _)| sizes.contains(&key_size))?;
    let end_date = end_date.and_then(since_epoch);
    is_past(end_date, at).then(|| FindingKind::WeakAlgorithm {
        material,
        algorithm: "RSA".to_owned(),
        key_size: Some(key_size),
        end_date,
    })
}

/// What is weak at `at` in a digest made with the algorithm `oid`, or that it is unsupported.
pub(crate) fn judge_digest(
    oid: ObjectIdentifier,
    material: Material,
    at: Duration,
) -> Option<FindingKind> {
    judge_hash(HashFunction::from_oid(oid).ok_or(oid), material, at)
}

/// What is weak at `at` in a digest made with `hash`, or that rades does not compute it.
pub(crate) fn judge_hash(
    hash: Result<HashFunction, impl Display>,
    material: Material,
    at: Duration,
) -> Option<FindingKind> {
    match hash {
        Ok(hash) => weak_hash(hash, material, at),
        Err(name) => Some(unsupported(name, material)),
    }
}

/// What is weak at `at` in the algorithm of a signature value and in the key of `certificate`, an
/// Ed25519 one of small order at any time, or that rades does not compute the scheme.
pub(crate) fn judge_value(
    scheme: Result<Scheme, impl Display>,
    certificate: Option<&Certificate>,
    at: Duration,
) -> Vec<FindingKind> {
    let key_size = certificate.and_then(rsa_key_size);
    let mut kinds = judge_scheme(scheme, key_size, Material::SignatureValue, at);
    if certificate.is_some_and(has_weak_key) {
        kinds.push(FindingKind::WeakKey);
    }
    kinds
}

/// What is weak at `at` in the signature of its issuer on `certificate`, which is `material`, or that
/// rades does not compute its scheme.
pub(super) fn judge_certificate(
    certificate: &Certificate,
    material: Material,
    at: Duration,
) -> Vec<FindingKind> {
    let scheme = certificate_scheme(certificate);
    // An RSA value is as long as the modulus of its key, which only the issuer's certificate has.
    let key_size = certificate.inner().signature().raw_bytes().len() * 8;
    let is_rsa = matches!(scheme, Ok(Scheme::RsaPkcs1v15(_) | Scheme::RsaPss { .. }));
    let mut kinds = judge_scheme(scheme, Some(key_size), material, at);
    // Of the signature value, `verify` says it.
    if is_rsa && !RSA_SIZES.contains(&key_size) {
        kinds.push(unsupported(RSA_ENCRYPTION, material));
    }
    kinds
}

/// What is weak at `at` in the signature, which is `material`, that the key of `issuer` made with
/// `scheme`.
pub(super) fn judge_signature_by(
    issuer: &Certificate,
    scheme: Scheme,
    material: Material,
    at: Duration,
) -> Vec<FindingKind> {
    let scheme = Ok::<_, ObjectIdentifier>(scheme);
    judge_scheme(scheme, rsa_key_size(issuer), material, at)
}

fn judge_scheme(
    scheme: Result<Scheme, impl Display>,
    key_size: Option<usize>,
    material: Material,
    at: Duration,
) -> Vec<FindingKind> {
    let (hash, key_size) = match scheme {
        Ok(Scheme::RsaPkcs1v15(hash) | Scheme::RsaPss { digest: hash, .. }) => (hash, key_size),
        Ok(Scheme::Ecdsa(hash)) => (hash, None),
        // Its SHA-512 is part of the scheme, and has no end date.
        Ok(Scheme::Ed25519) => return Vec::new(),
        Err(oid) => return vec![unsupported(oid, material)],
    };
    let key = key_size.and_then(|key_size| weak_rsa_key(key_size, material, at));
    weak_hash(hash, material, at)
        .into_iter()
        .chain(key)
        .collect()
}

fn unsupported(name: impl Display, material: Material) -> FindingKind {
    FindingKind::UnsupportedAlgorithm {
        material,
        algorithm: name.to_string(),
    }
}
