//! What the caller of a comparison already knows of the newer PDF.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ops::Bound;

use super::Pair;
use super::pages::{Partners, Relation};
use crate::pdf::object::Id;
use crate::pdf::spot::{Spot, Step};

pub(super) enum Rule<P> {
    Explained,
    Apart(P),
}

/// What to do with some spots of the newer PDF.
pub(crate) struct Rules<P> {
    by_holder: HashMap<Option<Id>, BTreeMap<Vec<Step>, Rule<P>>>,
    partners: Option<Partners>,
    /// The parts that differ by all that they lead to.
    whole: BTreeSet<P>,
    /// The older and the newer object of what was compared before.
    pub(super) judged: HashSet<(Id, Id)>,
    /// Objects of the older PDF that arrays may no longer have.
    pub(super) lost: HashSet<Id>,
}

impl<P> Default for Rules<P> {
    fn default() -> Self {
        Self {
            by_holder: HashMap::new(),
            partners: None,
            whole: BTreeSet::new(),
            judged: HashSet::new(),
            lost: HashSet::new(),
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

    /// As [`set_apart`](Self::set_apart), but what differs under several of these parts is of each.
    pub(crate) fn set_whole_apart(&mut self, spot: Spot, part: P)
    where
        P: Copy + Ord,
    {
        self.whole.insert(part);
        self.set_apart(spot, part);
    }

    pub(super) fn is_whole(&self, part: &P) -> bool
    where
        P: Ord,
    {
        self.whole.contains(part)
    }

    /// Compares each page with its partner only, but for what it shows, and leaves out how the tree
    /// is made.
    pub(crate) fn pair_pages(&mut self, partners: Partners) {
        for spot in partners.explained() {
            self.explain(spot);
        }
        self.partners = Some(partners);
    }

    /// What a reference to `one` that is now to `other` leads to.
    pub(super) fn relation(&self, one: Option<Id>, other: Id) -> Relation {
        let partners = self.partners.as_ref();
        partners.map_or(Relation::Same, |partners| partners.relation(one, other))
    }

    pub(super) fn in_page_tree(&self, id: Id) -> bool {
        let partners = self.partners.as_ref();
        partners.is_some_and(|partners| partners.knows(id))
    }

    /// The pairs to compare once the root of the page tree is, and the steps to them from it.
    pub(super) fn under(&self, root: Pair) -> &[(Pair, Vec<Step>)] {
        let partners = self.partners.as_ref();
        partners.map_or(&[], |partners| partners.under(root))
    }

    /// Leaves out what `one` and `other` hold where they are met as a pair.
    pub(crate) fn judged(&mut self, one: Id, other: Id) {
        self.judged.insert((one, other));
    }

    /// Leaves out that an array no longer has the older object `id`.
    pub(crate) fn lose(&mut self, id: Id) {
        self.lost.insert(id);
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
