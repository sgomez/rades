//! The fields that the changes of a revision reach, for the locks.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use super::State;
use super::classify::Part;
use super::form::{self, Node};
use crate::pdf::{Cursor, Difference, Id, Leads, PdfError, Spot};

/// The fields with a widget that left or joined a page, by the `/Annots` of the page.
type Moved = BTreeMap<Spot, BTreeSet<String>>;

/// Whether a path goes through the fields of the form.
pub(super) fn is_of_fields(path: &[String]) -> bool {
    matches!(path, [form, fields, ..] if form == "AcroForm" && fields == "Fields")
}

/// The `/Annots` that something differs in, if it is one of `moved`.
pub(super) fn array_of<'m>(
    difference: &Difference<Part>,
    moved: &'m Moved,
) -> Option<(&'m Spot, &'m BTreeSet<String>)> {
    // Any that has it is the last one before it.
    let (spot, fields) = moved.range(..=&difference.spot).next_back()?;
    difference.spot.is_in(spot).then_some((spot, fields))
}

/// The fields that a change is in and that it does not say by itself.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Reached {
    /// Those of each change, by its index.
    pub(super) within: HashMap<usize, BTreeSet<String>>,
    /// Those that are no longer there.
    pub(super) gone: Vec<String>,
}

impl Reached {
    /// Adds what the `unrecognized` differences reach, whose indices start at `first`.
    pub(super) fn find(
        &mut self,
        (before, after): (&State<'_>, &State<'_>),
        tree: &[Node],
        (unrecognized, leads): (&[Difference<Part>], &Leads),
        first: usize,
        (moved, pages): (&Moved, &HashSet<Id>),
    ) -> Result<(), PdfError> {
        if unrecognized.is_empty() {
            return Ok(());
        }
        if unrecognized.iter().any(|one| is_of_fields(&one.path)) {
            let names = before.form.names.difference(&after.form.names);
            self.gone = names.cloned().collect();
        }
        let reader = after.reader();
        let mut fields = HashMap::new();
        for (name, node) in form::nodes(&reader, tree)? {
            for id in std::iter::once(node.id).chain(node.widgets.iter().copied()) {
                fields.entry(id).or_insert_with(|| (name.clone(), node));
            }
        }
        // What a page or the catalog holds is not of the field that leads to it.
        let catalog = Cursor::catalog(&reader)?.id();
        let is_end =
            |id: &Id| fields.contains_key(id) || pages.contains(id) || catalog == Some(*id);
        for (index, difference) in unrecognized.iter().enumerate() {
            let mut found = BTreeSet::new();
            if let Some((_, fields)) = array_of(difference, moved) {
                found.clone_from(fields);
            }
            let ends = leads.ends(&reader, difference, is_end)?;
            for (name, node) in ends.iter().filter_map(|id| fields.get(id)) {
                // A field below others that differs as a whole may not be the one now there.
                let is_item = matches!(&difference.path[..], [.., key, _] if key == "Kids");
                if node.kids.is_empty() || !is_item {
                    found.insert(name.clone());
                }
            }
            reader.budget.spend(found.iter().map(String::len).sum())?;
            if !found.is_empty() {
                self.within.insert(first + index, found);
            }
        }
        Ok(())
    }
}
