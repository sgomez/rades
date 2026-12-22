//! Scripts, automatic actions, attachments, optional content and output intents.
//!
//! They are gathered from wherever they can be and compared apart, so that one is told even in
//! something that is added or may change.

mod scan;

use std::collections::BTreeSet;

use super::State;
use super::annotations::{Pages, matched};
use super::change::{Change, Edit};
use super::classify::Findings;
use super::form::Node;
use crate::pdf::{self, Cursor, Marks, PdfError};
use scan::{Item, Scan};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum What {
    Script,
    AutomaticAction,
    Attachment,
    OptionalContent,
    OutputIntent,
}

impl What {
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

/// Finds the changes to them and leaves them out of the comparison. Returns the entries of an
/// annotation that are no change to it.
pub(super) fn find(
    before: &State<'_>,
    after: &State<'_>,
    (earlier_tree, tree): (&[Node], &[Node]),
    pages: Option<&Pages>,
    findings: &mut Findings,
) -> Result<Vec<&'static str>, PdfError> {
    let (older, newer) = (before.reader(), after.reader());
    let mut old = Scan::new(&older);
    old.document(earlier_tree, pages.map(|pages| &pages.old))?;
    let mut new = Scan::new(&newer);
    new.document(tree, pages.map(|pages| &pages.new))?;

    for spot in old.spots.into_iter().chain(new.spots) {
        findings.rules.explain(spot);
    }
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
        let matched = matched(&one, &other, handle, same)?;
        for (count, edit) in [
            (matched.added, Edit::Added),
            (matched.modified, Edit::Modified),
            (matched.removed, Edit::Removed),
        ] {
            if count > 0 {
                findings.changes.push(what.change(edit));
            }
        }
    }
    let scripted = old.script_annotation || new.script_annotation;
    Ok(["AA", "AF", "FS"]
        .into_iter()
        .chain(scripted.then_some("A"))
        .collect())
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
