//! `sigPId` and `sigPSt` as `jades::sign` writes them (TS 119 182-1, sections 5.2.7 and 5.3.3).

use super::Serialization;
use crate::json::{array, base64url, object, string};
use crate::{
    DigestAlgorithm, DocSpecification, Error, ExplicitPolicy, PolicyDocument, PolicyHashAlgorithm,
    PolicyIdentifier, PolicyQualifier, SignaturePolicyStore,
};

/// The `digAlg` identifiers of TS 119 182-1: SHA-1 has none.
const DIGEST_IDS: [(DigestAlgorithm, &str); 6] = [
    (DigestAlgorithm::Sha256, "S256"),
    (DigestAlgorithm::Sha384, "S384"),
    (DigestAlgorithm::Sha512, "S512"),
    (DigestAlgorithm::Sha3_256, "S3-256"),
    (DigestAlgorithm::Sha3_384, "S3-384"),
    (DigestAlgorithm::Sha3_512, "S3-512"),
];

fn digest_id(algorithm: PolicyHashAlgorithm) -> Result<&'static str, Error> {
    DIGEST_IDS
        .iter()
        .find(|(digest, _)| PolicyHashAlgorithm::Digest(*digest) == algorithm)
        .map(|(_, id)| *id)
        .ok_or(Error::PolicyHashNotInJades { algorithm })
}

pub(super) fn digest_algorithm(id: &str) -> Option<PolicyHashAlgorithm> {
    DIGEST_IDS
        .iter()
        .find(|(_, known)| *known == id)
        .map(|(digest, _)| PolicyHashAlgorithm::Digest(*digest))
}

fn oid_object(id: &str) -> String {
    object([("id", string(id))])
}

pub(super) fn document_id(specification: &DocSpecification) -> String {
    match specification {
        DocSpecification::Oid(oid) => format!("urn:oid:{oid}"),
        DocSpecification::Uri(uri) => uri.clone(),
    }
}

/// The value of the `sigPId` header parameter.
pub(super) fn signature_policy_id(policy: &ExplicitPolicy) -> Result<String, Error> {
    let expected = policy.hash_algorithm().output_len();
    if policy.hash().len() != expected {
        return Err(Error::PolicyHashLength {
            algorithm: policy.hash_algorithm(),
            expected,
            actual: policy.hash().len(),
        });
    }
    let (id, extra_uri) = match policy.identifier() {
        PolicyIdentifier::Oid(oid) => (format!("urn:oid:{oid}"), None),
        PolicyIdentifier::Uri(uri) => (uri.clone(), None),
        PolicyIdentifier::Both { oid, uri } => (format!("urn:oid:{oid}"), Some(uri.as_str())),
    };
    let mut members = vec![("id", oid_object(&id))];
    if !policy.has_zero_hash() {
        members.push(("digAlg", string(digest_id(policy.hash_algorithm())?)));
        members.push(("digVal", string(&base64url(policy.hash()))));
    }
    let mut qualifiers = Vec::new();
    if let Some(uri) = extra_uri {
        let repeated = policy
            .qualifiers()
            .iter()
            .any(|q| matches!(q, PolicyQualifier::Spuri(given) if given == uri));
        if !repeated {
            qualifiers.push(object([("spURI", string(uri))]));
        }
    }
    for qualifier in policy.qualifiers() {
        qualifiers.push(match qualifier {
            PolicyQualifier::Spuri(uri) => object([("spURI", string(uri))]),
            PolicyQualifier::DocSpecification(specification) => {
                object([("spDSpec", oid_object(&document_id(specification)))])
            }
            _ => {
                return Err(Error::PolicyQualifierNotInJades {
                    qualifier: "SPUserNotice",
                });
            }
        });
    }
    if !qualifiers.is_empty() {
        members.push(("sigPQuals", array(qualifiers)));
    }
    Ok(object(members))
}

/// The base64url `etsiU` component holding `store`, once the options and the serialization let
/// the signature carry it.
pub(super) fn store_component(
    store: &SignaturePolicyStore,
    policy: Option<&ExplicitPolicy>,
    serialization: Serialization,
) -> Result<String, Error> {
    let policy = policy
        .filter(|policy| !policy.has_zero_hash())
        .ok_or(Error::UnknownPolicyHash)?;
    if !store.fits(policy) {
        return Err(Error::PolicyDocumentMismatch);
    }
    if serialization == Serialization::Compact {
        return Err(Error::UnprotectedHeaderInCompact {
            attribute: "sigPSt",
        });
    }
    let document = match store.document() {
        PolicyDocument::Encoded(bytes) => ("sigPolDoc", string(&base64url(bytes))),
        PolicyDocument::LocalUri(uri) => ("sigPolLocalURI", string(uri)),
    };
    let spec = ("spDSpec", oid_object(&document_id(store.specification())));
    let component = object([("sigPSt", object([document, spec]))]);
    Ok(base64url(component.as_bytes()))
}
