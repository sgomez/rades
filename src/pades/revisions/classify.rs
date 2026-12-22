//! From the objects that differ to the changes they mean, with a module for each kind.

use std::collections::HashSet;

use super::change::{Change, Routine};
use super::{State, annotations, earlier, form, routine, signatures};
use crate::pdf::{self, Id, PdfError, Rules};

/// What is compared apart, since what differs in it has a meaning of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Part {
    /// The `/SigFlags` of the form.
    SignatureFlags,
    FormResources,
    StructureTree,
    ValidationData,
    Routine(Routine),
}

/// The changes found so far, and the rules to leave out of the comparison what they explain.
#[derive(Default)]
pub(super) struct Findings {
    pub(super) changes: Vec<Change>,
    pub(super) rules: Rules<Part>,
    /// The widgets of earlier signatures, whose place on the pages is judged with them.
    pub(super) settled: HashSet<Id>,
}

/// What `after` changed. What no kind explains is unrecognized, never left out.
pub(super) fn changes(before: &State<'_>, after: &State<'_>) -> Result<Vec<Change>, PdfError> {
    let mut findings = Findings::default();
    let (old_tree, tree) = (form::read(before)?, form::read(after)?);
    let pages = annotations::read(before, after)?;
    signatures::find(before, after, &tree, &mut findings)?;
    let trees = (&old_tree[..], &tree[..]);
    earlier::find(before, after, trees, pages.as_ref(), &mut findings)?;
    if let Some(pages) = &pages {
        annotations::find(before, after, trees, pages, &mut findings)?;
    }
    routine::find(after, &mut findings)?;
    let Findings {
        mut changes, rules, ..
    } = findings;

    let accompanied = changes.iter().any(may_bring_others);
    let signed = changes.iter().any(changes_signatures);
    let (older, newer) = (before.reader(), after.reader());
    let mut unrecognized = Vec::new();
    for difference in pdf::compare(&older, &newer, "Root", &rules)? {
        let meaning = match difference.part {
            Some(Part::SignatureFlags) if signed => continue,
            Some(Part::FormResources) if accompanied => Some(Change::FormResources),
            Some(Part::StructureTree) if accompanied => Some(Change::StructureTree),
            Some(Part::ValidationData) => Some(routine::validation_data(before, after)?),
            Some(Part::Routine(routine)) => Some(Change::Routine(routine)),
            _ => None,
        };
        match meaning {
            None => unrecognized.push(Change::Unrecognized {
                path: difference.path,
            }),
            // The differences of a part are one change.
            Some(change) if changes.contains(&change) => {}
            Some(change) => changes.push(change),
        }
    }
    if !pdf::compare(&older, &newer, "Info", &rules)?.is_empty() {
        changes.push(Change::Routine(Routine::Information));
    }
    changes.append(&mut unrecognized);
    Ok(changes)
}

/// Whether a change may need others in the structure tree or in the resources of the form.
pub(super) fn may_bring_others(change: &Change) -> bool {
    match change {
        Change::SignatureAdded { .. }
        | Change::SignatureFieldAdded { .. }
        | Change::DocumentTimeStampAdded { .. }
        | Change::SignatureRemoved { .. }
        | Change::AnnotationAdded { .. }
        | Change::AnnotationModified { .. }
        | Change::AnnotationRemoved { .. } => true,
        Change::ValidationDataAdded
        | Change::ValidationDataReplaced
        | Change::ValidationDataRemoved
        | Change::Routine(_)
        | Change::StructureTree
        | Change::FormResources
        | Change::SignatureAltered { .. }
        | Change::CertificationAltered { .. }
        | Change::CertificationRemoved { .. }
        | Change::Unrecognized { .. } => false,
    }
}

/// Whether a change may set the `/SigFlags` of the form.
fn changes_signatures(change: &Change) -> bool {
    matches!(
        change,
        Change::SignatureAdded { .. }
            | Change::SignatureFieldAdded { .. }
            | Change::DocumentTimeStampAdded { .. }
            | Change::SignatureRemoved { .. }
    )
}
