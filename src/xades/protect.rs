//! Refuses an addition that would change what an earlier signature covers.

use crate::Error;
use crate::xml::{self, DSIG, NodeId, Unevaluable};

/// The XAdES namespaces that define an `ArchiveTimeStamp`.
const ARCHIVE_NAMESPACES: [&str; 4] = [
    "http://uri.etsi.org/01903/v1.2.2#",
    "http://uri.etsi.org/01903/v1.3.2#",
    "http://uri.etsi.org/01903/v1.4.1#",
    "http://uri.etsi.org/01903/v1.1.1#",
];

/// Checks `after`, which is `before` with the elements whose `Id` is in `added` inserted: every
/// reference of every earlier signature has to cover the same octets in both.
///
/// The external references of `augmented`, the signature an unsigned property goes into, are
/// left out: they cannot cover the document that holds the signature's own value.
pub(super) fn check(
    before: &xml::Document,
    after: &xml::Document,
    added: &[&str],
    augmented: Option<NodeId>,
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
    let earlier = references(before, &[]);
    let later = references(after, &added);
    assert_eq!(earlier.len(), later.len(), "an addition only inserts");
    for ((signature, reference, holder, node), (.., moved)) in earlier.into_iter().zip(later) {
        let unevaluable = |reason: String| Error::EarlierReferenceUnevaluable {
            signature,
            reference,
            reason,
        };
        let covered = match before.reference_output(node) {
            Err(Unevaluable::External(uri)) if !uri.is_empty() && augmented == Some(holder) => {
                continue;
            }
            covered => covered.map_err(|e| unevaluable(e.to_string()))?,
        };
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

/// The `ds:SignedInfo` references of every signature outside `skipped`, each with the positions
/// of its signature and of itself, from 1, and its signature.
fn references(document: &xml::Document, skipped: &[NodeId]) -> Vec<(usize, usize, NodeId, NodeId)> {
    document
        .elements()
        .filter(|&e| document.is(e, DSIG, "Signature"))
        .filter(|&e| {
            !std::iter::once(e)
                .chain(document.ancestors(e))
                .any(|a| skipped.contains(&a))
        })
        .enumerate()
        .flat_map(|(i, signature)| {
            document
                .child(signature, DSIG, "SignedInfo")
                .into_iter()
                .flat_map(move |info| document.children_named(info, DSIG, "Reference"))
                .enumerate()
                .map(move |(j, reference)| (i + 1, j + 1, signature, reference))
        })
        .collect()
}
