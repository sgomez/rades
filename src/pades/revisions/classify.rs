//! From the objects that differ to the changes they mean, with a module for each kind.

use std::collections::{BTreeSet, HashSet};

use super::change::{Change, Routine};
use super::explain::{Touched, explain};
use super::{State, active, annotations, earlier, fields, form, pages, routine, signatures};
use crate::pdf::{self, Id, PdfError, Rules};

/// What is compared apart, since what differs in it has a meaning of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Part {
    /// How the field with this index in [`Findings::fields`] looks. First, so that a font of the
    /// form that redraws a field is not only a resource.
    Appearance(usize),
    /// When a widget of that field was modified.
    WidgetDate(usize),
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
    /// The names of the fields that may look different.
    pub(super) fields: Vec<String>,
}

/// What `after` changed. What no kind explains is unrecognized, never left out.
pub(super) fn changes(before: &State<'_>, after: &State<'_>) -> Result<Vec<Change>, PdfError> {
    let mut findings = Findings::default();
    let tree = form::read(after)?;
    let earlier_tree = form::read(before)?;
    let trees = (&earlier_tree[..], &tree[..]);
    let mut touched = Touched::default();
    signatures::find(before, after, &mut touched, &mut findings)?;
    let paired = pages::find(before, after, &mut findings)?;
    let pages = annotations::read(before, after, paired)?;
    earlier::find(
        before,
        after,
        trees,
        pages.as_ref(),
        &mut touched,
        &mut findings,
    )?;
    fields::find(before, after, trees, &mut touched, &mut findings)?;
    explain(after, &tree, &touched, &mut findings)?;
    let apart = active::find(before, after, trees, pages.as_ref(), &mut findings)?;
    if let Some(pages) = &pages {
        annotations::find(before, after, trees, pages, &apart, &mut findings)?;
    }
    routine::find(after, &mut findings)?;
    let Findings {
        mut changes,
        rules,
        fields: names,
        ..
    } = findings;

    let mut accompanied = changes.iter().any(may_bring_others);
    let signed = changes.iter().any(changes_signatures);
    let (older, newer) = (before.reader(), after.reader());
    let mut unrecognized = Vec::new();
    let mut met = BTreeSet::new();
    for difference in pdf::compare(&older, &newer, "Root", &rules)? {
        let meaning = match difference.part {
            Some(Part::Appearance(field)) => {
                accompanied = true;
                let field = names[field].clone();
                Some(Change::FieldAppearanceChanged { field })
            }
            Some(Part::WidgetDate(field)) if met.contains(&Part::Appearance(field)) => continue,
            Some(Part::SignatureFlags) if signed => continue,
            Some(Part::FormResources) if accompanied => Some(Change::FormResources),
            Some(Part::StructureTree) if accompanied => Some(Change::StructureTree),
            Some(Part::ValidationData) => Some(routine::validation_data(before, after)?),
            Some(Part::Routine(routine)) => Some(Change::Routine(routine)),
            _ => None,
        };
        // The differences of a part are one change.
        let first = difference.part.is_none_or(|part| met.insert(part));
        match meaning {
            None => unrecognized.push(Change::Unrecognized {
                path: difference.path,
            }),
            Some(change) if first => changes.push(change),
            Some(_) => {}
        }
    }
    if !pdf::compare(&older, &newer, "Info", &Rules::<Part>::default())?.is_empty() {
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
        | Change::FieldFilled { .. }
        | Change::FieldAppearanceChanged { .. }
        | Change::FieldAdded { .. }
        | Change::AnnotationAdded { .. }
        | Change::AnnotationModified { .. }
        | Change::AnnotationRemoved { .. } => true,
        Change::ValidationDataAdded
        | Change::ValidationDataReplaced
        | Change::ValidationDataRemoved
        | Change::Routine(_)
        | Change::Script(_)
        | Change::AutomaticAction(_)
        | Change::Attachment(_)
        | Change::OptionalContent(_)
        | Change::OutputIntent(_)
        | Change::StructureTree
        | Change::FormResources
        | Change::PageAdded { .. }
        | Change::PageRemoved { .. }
        | Change::PageAltered { .. }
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
