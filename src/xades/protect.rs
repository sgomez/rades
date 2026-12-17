//! Refuses an addition that would change what an earlier signature covers.

use crate::Error;
use crate::xml::{self, DSIG, NodeId};

/// The XAdES namespaces that define an `ArchiveTimeStamp`.
const ARCHIVE_NAMESPACES: [&str; 4] = [
    "http://uri.etsi.org/01903/v1.2.2#",
    "http://uri.etsi.org/01903/v1.3.2#",
    "http://uri.etsi.org/01903/v1.4.1#",
    "http://uri.etsi.org/01903/v1.1.1#",
];

/// Checks `after`, which is `before` with the signatures whose `Id` is in `added` inserted, and
/// maybe a new root: every earlier `ds:SignedInfo` has to canonicalize, and every earlier reference
/// to cover, the same octets in both. A reference to one of the external URIs in `untouched`, whose
/// content the addition signs as it is, is left alone.
pub(super) fn check(
    before: &xml::Document,
    after: &xml::Document,
    added: &[&str],
    untouched: &[&str],
) -> Result<(), Error> {
    if before.elements().any(|e| {
        ARCHIVE_NAMESPACES
            .iter()
            .any(|namespace| before.is(e, namespace, "ArchiveTimeStamp"))
    }) {
        return Err(Error::ArchiveTimeStamp);
    }
    let identifiers = after.identifiers();
    let added: Vec<NodeId> = added
        .iter()
        .map(|id| identifiers[id].expect("rades writes each identifier once"))
        .collect();
    let earlier = signatures(before, &[]);
    let later = signatures(after, &added);
    assert_eq!(earlier.len(), later.len(), "an addition only inserts");
    for (i, (&first, &moved)) in earlier.iter().zip(&later).enumerate() {
        // A new root's namespace is the only context of a `ds:SignedInfo` an addition changes.
        if before.namespaces(first) == after.namespaces(moved) {
            continue;
        }
        let signature = i + 1;
        let canonical = |document: &xml::Document, node| {
            document
                .child(node, DSIG, "SignedInfo")
                .map(|info| document.canonical_signed_info(info))
                .transpose()
                .map_err(|method| Error::EarlierSignedInfoUnevaluable { signature, method })
        };
        if canonical(before, first)? != canonical(after, moved)? {
            return Err(Error::EarlierSignedInfoBroken { signature });
        }
    }
    let earlier = references(before, &earlier);
    let later = references(after, &later);
    assert_eq!(earlier.len(), later.len(), "an addition only inserts");
    for ((signature, reference, node), (_, _, moved)) in earlier.into_iter().zip(later) {
        if before
            .attribute(node, "URI")
            .is_some_and(|uri| untouched.contains(&uri))
        {
            continue;
        }
        let unevaluable = |reason: String| Error::EarlierReferenceUnevaluable {
            signature,
            reference,
            reason,
        };
        let covered = before
            .reference_output(node)
            .map_err(|e| unevaluable(e.to_string()))?;
        let still = after
            .reference_output(moved)
            .map_err(|e| unevaluable(e.to_string()))?;
        if covered != still {
            return Err(Error::EarlierSignatureBroken {
                signature,
                reference,
            });
        }
    }
    Ok(())
}

/// Every `ds:Signature` of `document` outside the subtrees of `skipped`, in document order.
fn signatures(document: &xml::Document, skipped: &[NodeId]) -> Vec<NodeId> {
    document
        .elements()
        .filter(|&e| document.is(e, DSIG, "Signature"))
        .filter(|&e| {
            !std::iter::once(e)
                .chain(document.ancestors(e))
                .any(|a| skipped.contains(&a))
        })
        .collect()
}

/// The `ds:SignedInfo` references of `signatures`, each with the positions of its signature and
/// of itself, from 1.
fn references(document: &xml::Document, signatures: &[NodeId]) -> Vec<(usize, usize, NodeId)> {
    signatures
        .iter()
        .enumerate()
        .flat_map(|(i, &signature)| {
            document
                .child(signature, DSIG, "SignedInfo")
                .into_iter()
                .flat_map(move |info| document.children_named(info, DSIG, "Reference"))
                .enumerate()
                .map(move |(j, reference)| (i + 1, j + 1, reference))
        })
        .collect()
}
