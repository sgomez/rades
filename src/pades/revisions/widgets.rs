//! Which widgets of both revisions are the same: those of the same field, whatever their numbers.

use std::collections::{HashMap, HashSet, VecDeque};

use super::form::{self, Node};
use crate::pdf::{Id, PdfError, Reader};

pub(super) struct Pair {
    /// The older and the newer widget.
    pub(super) ids: (Id, Id),
    /// The object of the newer field.
    pub(super) holder: Id,
    pub(super) field: String,
}

/// The widgets of one revision.
#[derive(Default)]
pub(super) struct Side {
    pub(super) all: HashSet<Id>,
    /// The indices of the pairs that each is in, if it is in any.
    pub(super) pairs: HashMap<Id, Vec<usize>>,
}

impl Side {
    /// Whether it is of a field that the other revision does not have.
    pub(super) fn is_alone(&self, id: Id) -> bool {
        self.all.contains(&id) && !self.pairs.contains_key(&id)
    }
}

#[derive(Default)]
pub(super) struct Widgets {
    pub(super) pairs: Vec<Pair>,
    pub(super) old: Side,
    pub(super) new: Side,
}

impl Widgets {
    pub(super) fn read(
        older: &Reader<'_>,
        newer: &Reader<'_>,
        (old_tree, tree): (&[Node], &[Node]),
    ) -> Result<Self, PdfError> {
        let mut widgets = Self::default();
        let mut earlier: HashMap<String, VecDeque<&Node>> = HashMap::new();
        for (name, node) in form::nodes(older, old_tree)? {
            widgets.old.all.extend(&node.widgets);
            earlier.entry(name).or_default().push_back(node);
        }
        let mut left = Vec::new();
        for (field, node) in form::nodes(newer, tree)? {
            widgets.new.all.extend(&node.widgets);
            // In the order of the field, as the comparison pairs them.
            let old = earlier.get_mut(&field).and_then(VecDeque::pop_front);
            let old = old.map_or(&[][..], |old| &old.widgets);
            for (one, other) in old.iter().zip(&node.widgets) {
                widgets.add((*one, *other), node.id, field.clone());
            }
            let rest = node.widgets.iter().skip(old.len());
            left.extend(rest.map(|id| (*id, node.id, field.clone())));
        }
        // One that is in both under another field is still the same.
        for (id, holder, field) in left {
            if widgets.old.is_alone(id) && widgets.new.is_alone(id) {
                widgets.add((id, id), holder, field);
            }
        }
        Ok(widgets)
    }

    fn add(&mut self, ids: (Id, Id), holder: Id, field: String) {
        let index = self.pairs.len();
        self.old.pairs.entry(ids.0).or_default().push(index);
        self.new.pairs.entry(ids.1).or_default().push(index);
        self.pairs.push(Pair { ids, holder, field });
    }
}
