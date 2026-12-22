//! Which fields and widgets of both revisions are the same, whatever their numbers.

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

/// The fields and widgets of one revision.
#[derive(Default)]
pub(super) struct Side {
    pub(super) all: HashSet<Id>,
    /// The indices of the pairs that each is in, if it is in any.
    pub(super) pairs: HashMap<Id, Vec<usize>>,
    /// The number of the pair of each field, if it is in one.
    pub(super) fields: HashMap<Id, Option<usize>>,
}

impl Side {
    /// Whether it is a field or a widget of one.
    pub(super) fn has(&self, id: Id) -> bool {
        self.fields.contains_key(&id) || self.all.contains(&id)
    }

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
        let (old_fields, fields) = (form::nodes(older, old_tree)?, form::nodes(newer, tree)?);
        widgets.pair_fields(&old_fields, &fields);
        for (name, node) in old_fields {
            widgets.old.all.extend(&node.widgets);
            earlier.entry(name).or_default().push_back(node);
        }
        let mut left = Vec::new();
        for (field, node) in fields {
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

    fn pair_fields(&mut self, old: &[(String, &Node)], new: &[(String, &Node)]) {
        let mut pairs = (HashMap::new(), HashMap::new());
        let (mut one_left, mut other_left) = (vec![true; old.len()], vec![true; new.len()]);
        // Those that keep both first, as others may have the same name.
        for by in [(true, true), (true, false), (false, true)] {
            let handle = |(name, node): &(String, &Node)| {
                (by.0.then(|| name.clone()), by.1.then_some(node.id))
            };
            let mut candidates: HashMap<_, VecDeque<usize>> = HashMap::new();
            for (at, field) in old.iter().enumerate().filter(|(at, _)| one_left[*at]) {
                candidates.entry(handle(field)).or_default().push_back(at);
            }
            for (at, field) in new.iter().enumerate() {
                if !other_left[at] {
                    continue;
                }
                let found = candidates.get_mut(&handle(field));
                if let Some(one) = found.and_then(VecDeque::pop_front) {
                    (one_left[one], other_left[at]) = (false, false);
                    pairs.0.insert(old[one].1.id, Some(at));
                    pairs.1.insert(field.1.id, Some(at));
                }
            }
        }
        for (fields, paired) in [(old, &mut pairs.0), (new, &mut pairs.1)] {
            for (_, node) in fields {
                paired.entry(node.id).or_insert(None);
            }
        }
        (self.old.fields, self.new.fields) = pairs;
    }

    fn add(&mut self, ids: (Id, Id), holder: Id, field: String) {
        let index = self.pairs.len();
        self.old.pairs.entry(ids.0).or_default().push(index);
        self.new.pairs.entry(ids.1).or_default().push(index);
        self.pairs.push(Pair { ids, holder, field });
    }
}
