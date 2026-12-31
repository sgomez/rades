//! The time stamps of a signature, each over what its property covers (EN 319 132-1, sections 5.2.8
//! and 5.3).

use std::collections::HashMap;

use super::reference::References;
use crate::validation::{
    FindingKind, HashFunction, InputContext, Material, SignedObject, TimeStampReport, judge_other,
    judge_token_by,
};
use crate::xades::Signature;
use crate::xades::read::{Covered, Include, TimeStampProperty};
use crate::xml::{self, Canonicalization, DSIG, NodeId, NodeSet};

/// The digest of what a property covers with a hash rades computes, or why it is not known.
type Digest = Result<Option<Vec<u8>>, FindingKind>;

/// The reports of the signature time stamps of `signature`, which is the element `node`.
pub(super) fn signature(
    xml: &xml::Document,
    signature: &Signature,
    node: NodeId,
    context: &InputContext<'_>,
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
    context: &InputContext<'_>,
) -> Vec<TimeStampReport> {
    let stamps = signature
        .claims()
        .map(Signature::content_time_stamps)
        .unwrap_or_default();
    if stamps.is_empty() {
        return Vec::new();
    }
    let all: Vec<_> = references.but_signed_properties().collect();
    let positions = references.positions();
    judge(
        stamps,
        &SignedObject::Content,
        context,
        |covered, c14n, hash| {
            let output_of = |include: &Include| {
                let id = include.uri.strip_prefix('#');
                let id = id.filter(|_| include.is_referenced_data);
                let Some(&position) = id.and_then(|id| positions.get(id)) else {
                    let uri = include.uri.clone();
                    let object = SignedObject::Reference { uri };
                    return Err(FindingKind::SignedDataNotFound { object });
                };
                references.output(position, c14n)
            };
            match covered {
                Covered::Included(includes) if !includes.is_empty() => {
                    digest(includes.iter().map(output_of), hash)
                }
                Covered::AllReferences if !all.is_empty() => {
                    let parts = all
                        .iter()
                        .map(|&position| references.output(position, c14n));
                    digest(parts, hash)
                }
                _ => {
                    let object = SignedObject::Content;
                    Err(FindingKind::SignedDataNotFound { object })
                }
            }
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
    context: &InputContext<'_>,
    digest: impl Fn(&Covered, &Canonicalization, Option<HashFunction>) -> Digest,
) -> Vec<TimeStampReport> {
    // Many tokens over the same would otherwise evaluate every reference once each.
    let mut digests = HashMap::new();
    let mut digest_of = |stamp: &TimeStampProperty, same, hash| match &stamp.canonicalization {
        Ok(c14n) => digests
            .entry((same, hash))
            .or_insert_with(|| digest(&stamp.covered, c14n, hash))
            .clone(),
        Err(uri) => Err(FindingKind::UnsupportedAlgorithm {
            material: Material::TimeStampImprint,
            algorithm: uri.clone(),
        }),
    };
    let mut reports = Vec::new();
    // The first property over the same as each, so that a long list is hashed once and not for
    // each of its tokens.
    let mut firsts = HashMap::new();
    for (position, stamp) in stamps.iter().enumerate() {
        let over = (&stamp.covered, &stamp.canonicalization);
        let same = *firsts.entry(over).or_insert(position);
        let tokens = stamp.stamps.tokens.iter();
        reports.extend(tokens.map(|token| {
            judge_token_by(token, object, context, |hash| digest_of(stamp, same, hash))
        }));
    }
    let others = stamps.iter().flat_map(|stamp| &stamp.stamps.others);
    reports.extend(others.map(|value| judge_other(value, context)));
    reports
}
