//! The algorithms XML names by URI, and what each is worth at a time.

use std::time::Duration;

use super::certificate;
use crate::validation::{
    FindingKind, HashFunction, Material, Scheme, judge_certificate, judge_hash, judge_value,
};
use crate::xades::{Signature, uri};
use crate::{Certificate, DigestAlgorithm, SignatureAlgorithm};

/// Those rades creates with, SHA-1 included.
fn digest_algorithms() -> impl Iterator<Item = DigestAlgorithm> {
    std::iter::once(DigestAlgorithm::Sha1).chain(DigestAlgorithm::ALL)
}

/// The hash function a `DigestMethod` names, or its URI if rades does not compute it.
pub(super) fn hash_function(method: &str) -> Result<HashFunction, String> {
    digest_algorithms()
        .find(|&digest| uri::digest(digest) == method)
        .map(HashFunction::from)
        .ok_or_else(|| method.to_owned())
}

/// The scheme the `SignatureMethod` names, or its URI if rades does not compute it.
pub(super) fn scheme(signature: &Signature) -> Result<Scheme, String> {
    let method = signature.signature_method();
    let names = |algorithm| uri::signature(algorithm).is_ok_and(|uri| uri == method);
    digest_algorithms()
        .find_map(|digest| {
            if names(SignatureAlgorithm::RsaPkcs1v15(digest)) {
                Some(Scheme::RsaPkcs1v15(digest.into()))
            } else if names(SignatureAlgorithm::RsaPss(digest)) {
                Some(Scheme::RsaPss {
                    digest: digest.into(),
                    salt_len: digest.output_len(),
                })
            } else if names(SignatureAlgorithm::Ecdsa(digest)) {
                Some(Scheme::Ecdsa(digest.into()))
            } else {
                None
            }
        })
        .ok_or_else(|| method.to_owned())
}

/// What the algorithm of each piece of material is worth at `now`, whether or not it was checked.
pub(super) fn judge(
    signature: &Signature,
    certificate: Option<&Certificate>,
    now: Duration,
) -> Vec<FindingKind> {
    let mut kinds = judge_value(scheme(signature), certificate, now);
    let digest = |method: &str, material| judge_hash(hash_function(method), material, now);
    kinds.extend(
        signature
            .references()
            .iter()
            .filter_map(|reference| digest(reference.digest_method(), Material::MessageDigest)),
    );
    kinds.extend(certificate::reference(signature).and_then(|reference| {
        let material = Material::SigningCertificateReference;
        digest(reference.digest_method(), material)
    }));
    if let Some(certificate) = certificate {
        kinds.extend(judge_certificate(certificate, now));
    }
    kinds
}
