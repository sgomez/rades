//! The fields that the changes of a revision reach, for the locks.

use std::collections::HashMap;

use super::change::Change;
use super::{State, form};

/// The steps of a path from the fields of the form, if it goes through them.
pub(super) fn of_fields(path: &[String]) -> Option<&[String]> {
    match path {
        [form, fields, steps @ ..] if form == "AcroForm" && fields == "Fields" => Some(steps),
        _ => None,
    }
}

/// What the path of an unrecognized change in the form does not say by itself.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Reached {
    /// The field that each one is in, by the index of the change.
    pub(super) within: HashMap<usize, String>,
    /// The fields that are no longer there.
    pub(super) gone: Vec<String>,
}

pub(super) fn find(before: &State<'_>, after: &State<'_>, changes: &[Change]) -> Reached {
    let paths = changes.iter().enumerate().filter_map(|(index, change)| {
        let Change::Unrecognized { path } = change else {
            return None;
        };
        Some((index, of_fields(path)?))
    });
    let paths: Vec<_> = paths.collect();
    let mut reached = Reached::default();
    if paths.is_empty() {
        return reached;
    }
    let names = before.form.names.difference(&after.form.names);
    reached.gone = names.cloned().collect();
    // The changes were found by reading it.
    let tree = form::read(after).unwrap_or_default();
    for (index, steps) in paths {
        // An item of an array of fields that differs as a whole may not be the field now there.
        let item = match steps {
            [_] => true,
            [.., key, _] => key == "Kids",
            [] => false,
        };
        if let Some(field) = form::within(&tree, steps).filter(|_| !item) {
            reached.within.insert(index, field);
        }
    }
    reached
}
