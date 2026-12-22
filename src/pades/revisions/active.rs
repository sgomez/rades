//! Scripts, automatic actions, attachments, optional content and output intents.
//!
//! They are gathered from wherever they can be and compared apart, so that one is told even in
//! something that is added or may change.

mod scan;

use std::collections::BTreeSet;

use super::State;
use super::annotations::Pages;
use super::change::{Change, Edit};
use super::classify::Findings;
use super::form::Node;
use super::pairing::matched;
use crate::pdf::{self, Cursor, Marks, PdfError, Spot};
use scan::{Item, Scan};
pub(super) use scan::{apart, plain};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum What {
    Script,
    AutomaticAction,
    Attachment,
    OptionalContent,
    OutputIntent,
}

impl What {
    pub(super) const ALL: [Self; 5] = [
        Self::Script,
        Self::AutomaticAction,
        Self::Attachment,
        Self::OptionalContent,
        Self::OutputIntent,
    ];

    /// Whether one of these `changes` is to one of them.
    pub(super) fn is_in(self, changes: &[Change]) -> bool {
        let edits = [Edit::Added, Edit::Modified, Edit::Removed];
        edits
            .iter()
            .any(|edit| changes.contains(&self.change(*edit)))
    }

    fn change(self, edit: Edit) -> Change {
        match self {
            Self::Script => Change::Script(edit),
            Self::AutomaticAction => Change::AutomaticAction(edit),
            Self::Attachment => Change::Attachment(edit),
            Self::OptionalContent => Change::OptionalContent(edit),
            Self::OutputIntent => Change::OutputIntent(edit),
        }
    }
}

/// Finds the changes to them and leaves them out of the comparison.
pub(super) fn find(
    before: &State<'_>,
    after: &State<'_>,
    (earlier_tree, tree): (&[Node], &[Node]),
    pages: Option<&Pages>,
    findings: &mut Findings,
) -> Result<(), PdfError> {
    let (older, newer) = (before.reader(), after.reader());
    let mut old = Scan::new(&older);
    old.document(earlier_tree, pages.map(|pages| &pages.old))?;
    let mut new = Scan::new(&newer);
    new.document(tree, pages.map(|pages| &pages.new))?;

    explain_entries(&old, &new, findings);
    explain_names(before, after, findings)?;

    let no_marks = Marks::default();
    let marks = pages.map_or(&no_marks, |pages| &pages.marks);
    let same = |one: &Item, other: &Item| {
        let values = (&one.value, &other.value);
        Ok(one.what == other.what && pdf::same_values(&older, &newer, values, &[], marks)?)
    };
    let kinds: BTreeSet<_> = old.items.iter().chain(&new.items).map(|i| i.what).collect();
    for what in kinds {
        let of_kind = |items: Vec<Item>| -> Vec<Item> {
            items.into_iter().filter(|item| item.what == what).collect()
        };
        let (one, other) = (of_kind(old.items.clone()), of_kind(new.items.clone()));
        let handle = |item: &Item, by_object| match (by_object, item.id) {
            (false, _) => Some((item.entry, None, item.owner.clone())),
            (true, Some(id)) => Some((item.entry, Some(id), String::new())),
            (true, None) => None,
        };
        let matched = matched((&one, &other), &(handle, handle), same)?;
        for (items, indices, edit) in [
            (&other, matched.added, Edit::Added),
            (&other, matched.modified, Edit::Modified),
            (&one, matched.removed, Edit::Removed),
        ] {
            if indices.is_empty() {
                continue;
            }
            let fields: BTreeSet<_> = indices
                .into_iter()
                .filter_map(|index| items[index].field.clone())
                .collect();
            if !fields.is_empty() {
                findings.within.insert(findings.changes.len(), fields);
            }
            findings.changes.push(what.change(edit));
        }
    }
    Ok(())
}

/// Leaves the entries that the items are in out of the comparison, each in the object that has it
/// now: under the older number there may be something else.
fn explain_entries(old: &Scan<'_, '_>, new: &Scan<'_, '_>, findings: &mut Findings) {
    for spot in old.spots.iter().chain(&new.spots) {
        findings.rules.explain(spot.clone());
    }
    let items = old.items.iter().chain(&new.items);
    let held: BTreeSet<_> = items.map(|item| (&item.owner, item.entry)).collect();
    for (owner, entry) in held {
        for id in new.owners.get(owner).into_iter().flatten() {
            findings.rules.explain(Spot::entry(*id, entry));
        }
    }
}

/// Leaves out a `/Names` that is gone if it had nothing but what is compared apart.
fn explain_names(
    before: &State<'_>,
    after: &State<'_>,
    findings: &mut Findings,
) -> Result<(), PdfError> {
    let (older, newer) = (before.reader(), after.reader());
    let catalog = Cursor::catalog(&newer)?;
    if catalog.child(&newer, "Names")?.is_some() {
        return Ok(());
    }
    let names = Cursor::catalog(&older)?.child(&older, "Names")?;
    if names.is_some_and(|names| scan::holds_only_trees(&names)) {
        findings.rules.explain(catalog.entry("Names"));
    }
    Ok(())
}
