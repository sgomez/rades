//! `sigPId` and `sigPSt` read as the shared policy types, where that loses nothing.

use der::asn1::ObjectIdentifier;

use super::{Signature, base64_either};
use crate::jades::policy::digest_algorithm;
use crate::json::{self, Value};
use crate::{
    DocSpecification, ExplicitPolicy, PolicyDocument, PolicyIdentifier, PolicyQualifier,
    SignaturePolicyStore,
};

/// An object with no member outside `allowed`.
fn only<'a>(value: &'a Value, allowed: &[&str]) -> Option<&'a [(String, Value)]> {
    let members = value.as_object()?;
    members
        .iter()
        .all(|(name, _)| allowed.contains(&name.as_str()))
        .then_some(members)
}

/// The `id` of an `oId` object that has nothing else.
fn oid_id(value: &Value) -> Option<&str> {
    only(value, &["id"])?;
    value.get("id")?.as_str()
}

fn urn(text: &str) -> Option<ObjectIdentifier> {
    text.strip_prefix("urn:oid:")?.parse().ok()
}

fn specification(text: &str) -> DocSpecification {
    urn(text).map_or_else(
        || DocSpecification::Uri(text.to_owned()),
        DocSpecification::Oid,
    )
}

impl Signature {
    /// The policy `sigPId` names, as the shared type; `None` if there is none or the shared type
    /// would lose something: no digest, an `oId` with `desc` or `docRefs`, `digPSp`, a
    /// `spUserNotice`, or a digest of another length than its algorithm's. The header member is
    /// always there through [`header_member`](Self::header_member).
    ///
    /// `digVal` is read in base64 or base64url. An `id` that is a `urn:oid` with an `spURI`
    /// qualifier is read as [`PolicyIdentifier::Both`].
    #[must_use]
    pub fn signature_policy(&self) -> Option<ExplicitPolicy> {
        let policy = self.get("sigPId")?;
        only(policy, &["id", "digAlg", "digVal", "sigPQuals"])?;
        let id = oid_id(policy.get("id")?)?;
        let algorithm = digest_algorithm(policy.get("digAlg")?.as_str()?)?;
        let hash = base64_either(policy.get("digVal")?.as_str()?)?;
        if hash.len() != algorithm.output_len() {
            return None;
        }
        let mut uris = Vec::new();
        let mut qualifiers = Vec::new();
        for qualifier in policy
            .get("sigPQuals")
            .map_or(Some(&[][..]), Value::as_array)?
        {
            let [(name, value)] = qualifier.as_object()? else {
                return None;
            };
            match name.as_str() {
                "spURI" => {
                    uris.push(value.as_str()?.to_owned());
                    qualifiers.push(PolicyQualifier::Spuri(value.as_str()?.to_owned()));
                }
                "spDSpec" => qualifiers.push(PolicyQualifier::DocSpecification(specification(
                    oid_id(value)?,
                ))),
                _ => return None,
            }
        }
        let identifier = match (urn(id), uris.first()) {
            (Some(oid), Some(uri)) => {
                qualifiers.remove(0);
                PolicyIdentifier::Both {
                    oid,
                    uri: uri.clone(),
                }
            }
            (Some(oid), None) => PolicyIdentifier::Oid(oid),
            (None, _) => PolicyIdentifier::Uri(id.to_owned()),
        };
        Some(qualifiers.into_iter().fold(
            ExplicitPolicy::new(identifier, algorithm, hash),
            ExplicitPolicy::qualifier,
        ))
    }

    /// The policy document `sigPSt` keeps, as the shared type; `None` if there is none or it has
    /// more than the shared type holds. `sigPolDoc` is read in base64 or base64url.
    #[must_use]
    pub fn signature_policy_store(&self) -> Option<SignaturePolicyStore> {
        let component = self
            .components()
            .iter()
            .find(|component| component.name() == Some("sigPSt"))?;
        let root = json::parse(component.json()).ok()?;
        let store = root.get("sigPSt")?;
        only(store, &["sigPolDoc", "sigPolLocalURI", "spDSpec"])?;
        let document = match (store.get("sigPolDoc"), store.get("sigPolLocalURI")) {
            (Some(document), None) => PolicyDocument::Encoded(base64_either(document.as_str()?)?),
            (None, Some(uri)) => PolicyDocument::LocalUri(uri.as_str()?.to_owned()),
            _ => return None,
        };
        let specification = specification(oid_id(store.get("spDSpec")?)?);
        Some(SignaturePolicyStore::new(specification, document))
    }
}
