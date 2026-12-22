//! The algorithms XML names by URI, and what each is worth at a time.

use std::time::Duration;

use super::certificate;
use crate::validation::{
    FindingKind, HashFunction, Material, Scheme, judge_certificate, judge_hash, judge_value,
};
use crate::xades::{Reference, Signature, uri};
use crate::{Certificate, DigestAlgorithm, SignatureAlgorithm};

/// SHA-224, which rades only verifies (RFC 9231).
const SHA224: &str = "http://www.w3.org/2001/04/xmldsig-more#sha224";

/// The signature methods with SHA-224, the salt of RSA-PSS as long as the digest.
const SHA224_SCHEMES: [(&str, Scheme); 3] = [
    (
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha224",
        Scheme::RsaPkcs1v15(HashFunction::Sha224),
    ),
    (
        "http://www.w3.org/2007/05/xmldsig-more#sha224-rsa-MGF1",
        Scheme::RsaPss {
            digest: HashFunction::Sha224,
            salt_len: 28,
        },
    ),
    (
        "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha224",
        Scheme::Ecdsa(HashFunction::Sha224),
    ),
];

/// Those rades creates with, SHA-1 included.
fn digest_algorithms() -> impl Iterator<Item = DigestAlgorithm> {
    std::iter::once(DigestAlgorithm::Sha1).chain(DigestAlgorithm::ALL)
}

/// The hash function a `DigestMethod` names, or its URI if rades does not compute it.
pub(super) fn hash_function(method: &str) -> Result<HashFunction, String> {
    if method == SHA224 {
        return Ok(HashFunction::Sha224);
    }
    digest_algorithms()
        .find(|&digest| uri::digest(digest) == method)
        .map(HashFunction::from)
        .ok_or_else(|| method.to_owned())
}

/// The scheme the `SignatureMethod` names, or its URI if rades does not compute it.
pub(super) fn scheme(signature: &Signature) -> Result<Scheme, String> {
    let method = signature.signature_method();
    if let Some(&(_, scheme)) = SHA224_SCHEMES.iter().find(|(uri, _)| *uri == method) {
        return Ok(scheme);
    }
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
pub(super) fn judge<'a>(
    signature: &'a Signature,
    members: impl Iterator<Item = &'a Reference>,
    certificate: Option<&Certificate>,
    now: Duration,
) -> Vec<FindingKind> {
    let mut kinds = judge_value(scheme(signature), certificate, now);
    if signature.canonicalization().is_none() {
        kinds.push(FindingKind::UnsupportedAlgorithm {
            material: Material::SignatureValue,
            algorithm: signature.canonicalization_method().to_owned(),
        });
    }
    let digest = |method: &str, material| judge_hash(hash_function(method), material, now);
    kinds.extend(
        signature
            .references()
            .iter()
            .chain(members)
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
