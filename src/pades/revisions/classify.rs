//! From the objects that differ to the changes they mean, with a module for each kind.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use super::change::{Change, Routine};
use super::explain::{Touched, explain};
use super::reached::{self, Reached};
use super::{State, active, annotations, earlier, fields, form, pages, routine, signatures};
use crate::pdf::{self, Id, PdfError, Rules, Spot};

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
    /// The older and the newer widgets of earlier signatures, whose place on the pages is judged with
    /// them.
    pub(super) settled: (HashSet<Id>, HashSet<Id>),
    /// The fields with a widget that left or joined a page, by the `/Annots` of the page.
    pub(super) moved: BTreeMap<Spot, BTreeSet<String>>,
    /// The fields that a change is in and that it does not name, by its index.
    pub(super) within: HashMap<usize, BTreeSet<String>>,
    /// The names of the fields that may look different.
    pub(super) fields: Vec<String>,
}

/// What `after` changed. What no kind explains is unrecognized, never left out.
pub(super) fn changes(
    before: &State<'_>,
    after: &State<'_>,
) -> Result<(Vec<Change>, Reached), PdfError> {
    let mut findings = Findings::default();
    let tree = form::read(after)?;
    let earlier_tree = form::read(before)?;
    let trees = (&earlier_tree[..], &tree[..]);
    let mut touched = Touched::default();
    signatures::find(before, after, &mut touched, &mut findings)?;
    let paired = pages::find(before, after, &mut findings)?;
    let pages = annotations::read(before, after, trees, paired)?;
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
    active::find(before, after, trees, pages.as_ref(), &mut findings)?;
    if let Some(pages) = &pages {
        annotations::find(before, after, pages, &touched, &mut findings)?;
    }
    routine::find(after, &mut findings)?;
    let Findings {
        mut changes,
        rules,
        fields: names,
        moved,
        within,
        ..
    } = findings;

    let mut accompanied = changes.iter().any(may_bring_others);
    let signed = changes.iter().any(changes_signatures);
    let (older, newer) = (before.reader(), after.reader());
    let mut unrecognized = Vec::new();
    let mut met = BTreeSet::new();
    let mut told = BTreeSet::new();
    let (differences, leads) = pdf::compare(&older, &newer, "Root", &rules)?;
    for difference in differences {
        told.extend(reached::array_of(&difference, &moved).map(|(spot, _)| spot));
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
            None => unrecognized.push(difference),
            Some(change) if first => changes.push(change),
            Some(_) => {}
        }
    }
    let (information, _) = pdf::compare(&older, &newer, "Info", &Rules::<Part>::default())?;
    if !information.is_empty() {
        changes.push(Change::Routine(Routine::Information));
    }
    // Where something that looks the same took the place of a widget.
    let hidden = moved.iter().filter(|(spot, _)| !told.contains(spot));
    let mut hidden: BTreeSet<_> = hidden.flat_map(|(_, fields)| fields.clone()).collect();
    for change in &changes {
        if let Change::FieldAppearanceChanged { field } = change {
            hidden.remove(field);
        }
    }
    let hidden = hidden.into_iter();
    changes.extend(hidden.map(|field| Change::FieldAppearanceChanged { field }));
    let pages = pages.iter().flat_map(|pages| &pages.new.pages);
    let pages = pages.map(|page| page.id).collect();
    let mut reached = Reached {
        within,
        ..Reached::default()
    };
    reached.find(
        (before, after),
        &tree,
        (&unrecognized, &leads),
        changes.len(),
        (&moved, &pages),
    )?;
    let unrecognized = unrecognized.into_iter();
    changes.extend(unrecognized.map(|difference| Change::Unrecognized {
        path: difference.path,
    }));
    Ok((changes, reached))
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
