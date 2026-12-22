//! What the caller of a comparison already knows of the newer PDF.

use std::collections::{BTreeMap, HashMap};
use std::ops::Bound;

use crate::pdf::object::Id;
use crate::pdf::spot::{Spot, Step};

pub(super) enum Rule<P> {
    Explained,
    Apart(P),
}

/// What to do with some spots of the newer PDF.
pub(crate) struct Rules<P> {
    by_holder: HashMap<Option<Id>, BTreeMap<Vec<Step>, Rule<P>>>,
}

impl<P> Default for Rules<P> {
    fn default() -> Self {
        Self {
            by_holder: HashMap::new(),
        }
    }
}

impl<P> Rules<P> {
    /// Leaves out what is at `spot`; an item of an array only if the older one does not have it.
    pub(crate) fn explain(&mut self, spot: Spot) {
        self.set(spot, Rule::Explained);
    }

    /// Gives what differs under the entry at `spot` as of `part`, but for the objects that are also
    /// reached in another way.
    pub(crate) fn set_apart(&mut self, spot: Spot, part: P) {
        self.set(spot, Rule::Apart(part));
    }

    fn set(&mut self, spot: Spot, rule: Rule<P>) {
        let rules = self.by_holder.entry(spot.holder).or_default();
        rules.insert(spot.steps, rule);
    }

    pub(super) fn get(&self, holder: Option<Id>, steps: &[Step]) -> Option<&Rule<P>> {
        self.by_holder.get(&holder)?.get(steps)
    }

    /// Whether there is a rule for something in the value at these steps.
    pub(super) fn reach_into(&self, holder: Option<Id>, steps: &[Step]) -> bool {
        let after = (Bound::Excluded(steps), Bound::Unbounded);
        let rules = self.by_holder.get(&holder);
        let next = rules.and_then(|rules| rules.range::<[Step], _>(after).next());
        next.is_some_and(|(inside, _)| inside.starts_with(steps))
    }
}
