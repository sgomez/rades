//! The time stamps of a signature, each over what its property covers (EN 319 132-1, sections 5.2.8
//! and 5.3).

use std::collections::HashMap;

use super::reference::References;
use crate::validation::{
    Context, FindingKind, HashFunction, Material, SignedObject, TimeStampReport, judge_other,
    judge_token_by,
};
use crate::xades::Signature;
use crate::xades::read::{Covered, TimeStampProperty};
use crate::xml::{self, Canonicalization, DSIG, NodeId, NodeSet};

/// The digest of what a property covers with a hash rades computes, or why it is not known.
type Digest = Result<Option<Vec<u8>>, FindingKind>;

/// The reports of the signature time stamps of `signature`, which is the element `node`.
pub(super) fn signature(
    xml: &xml::Document,
    signature: &Signature,
    node: NodeId,
    context: &Context<'_>,
    budget: &xml::Budget,
) -> Vec<TimeStampReport> {
    let object = SignedObject::SignatureValue;
    let value = xml.child(node, DSIG, "SignatureValue");
    let stamps = signature.signature_time_stamps();
    judge(stamps, &object, context, |_, c14n, hash| {
        let object = object.clone();
        let value = match value {
            Some(value) => xml
                .canonicalize_within(&NodeSet::subtree(value), c14n, budget)
                .map_err(|_| FindingKind::WorkLimitReached { object }),
            None => Err(FindingKind::SignedDataNotFound { object }),
        };
        digest(std::iter::once(value), hash)
    })
}

/// The reports of the content time stamps over what `references` yield, none if the signer did not
/// sign the properties they are in.
pub(super) fn content(
    signature: &Signature,
    references: &References<'_>,
    context: &Context<'_>,
) -> Vec<TimeStampReport> {
    let stamps = signature
        .claims()
        .map(Signature::content_time_stamps)
        .unwrap_or_default();
    if stamps.is_empty() {
        return Vec::new();
    }
    let all: Vec<_> = references.but_signed_properties().map(Ok).collect();
    let positions = references.positions();
    judge(
        stamps,
        &SignedObject::Content,
        context,
        |covered, c14n, hash| {
            let mut covered: Vec<_> = match covered {
                Covered::Included(uris) => uris
                    .iter()
                    .map(|uri| {
                        let id = uri.strip_prefix('#');
                        let position = id.and_then(|id| positions.get(id)).copied();
                        position.ok_or_else(|| SignedObject::Reference { uri: uri.clone() })
                    })
                    .collect(),
                _ => all.clone(),
            };
            if covered.is_empty() {
                covered.push(Err(SignedObject::Content));
            }
            let parts = covered.into_iter().map(|position| match position {
                Ok(position) => references.output(position, c14n),
                Err(object) => Err(FindingKind::SignedDataNotFound { object }),
            });
            digest(parts, hash)
        },
    )
}

/// The digest of `parts` one after the other, which are evaluated even without a `hash`.
fn digest(
    mut parts: impl Iterator<Item = Result<Vec<u8>, FindingKind>>,
    hash: Option<HashFunction>,
) -> Digest {
    match hash {
        Some(hash) => hash.digest_parts(parts).map(Some),
        None => parts.try_for_each(|part| part.map(drop)).map(|()| None),
    }
}

/// The reports of `stamps`, the tokens first, which should be over `object`.
fn judge(
    stamps: &[TimeStampProperty],
    object: &SignedObject,
    context: &Context<'_>,
    digest: impl Fn(&Covered, &Canonicalization, Option<HashFunction>) -> Digest,
) -> Vec<TimeStampReport> {
    // Many tokens over the same would otherwise evaluate every reference once each.
    let mut digests = HashMap::new();
    let mut digest_of = |stamp: &TimeStampProperty, hash| match &stamp.canonicalization {
        Ok(c14n) => digests
            .entry((stamp.covered.clone(), c14n.clone(), hash))
            .or_insert_with(|| digest(&stamp.covered, c14n, hash))
            .clone(),
        Err(uri) => Err(FindingKind::UnsupportedAlgorithm {
            material: Material::TimeStampImprint,
            algorithm: uri.clone(),
        }),
    };
    let tokens = stamps
        .iter()
        .flat_map(|stamp| stamp.stamps.tokens.iter().map(move |token| (stamp, token)));
    let mut reports: Vec<_> = tokens
        .map(|(stamp, token)| judge_token_by(token, object, context, |hash| digest_of(stamp, hash)))
        .collect();
    let others = stamps.iter().flat_map(|stamp| &stamp.stamps.others);
    reports.extend(others.map(|value| judge_other(value, context)));
    reports
}
