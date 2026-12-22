//! Whether pages are the same, comparing each pair of objects once for all of them.

use std::collections::{HashMap, HashSet};

use super::pages::Relation;
use super::tree::{Page, SHOWN};
use super::{At, Comparison, Pair, Place};
use crate::pdf::PdfError;
use crate::pdf::object::Id;
use crate::pdf::spot::Step;

/// What a comparison notes of the pairs, by their places.
pub(super) struct Trial {
    /// The pages of each PDF, which a page does not hold though it may lead to them.
    older: HashSet<Id>,
    newer: HashSet<Id>,
    /// Each place and one that it leads to.
    links: Vec<(usize, usize)>,
    /// Those that are not the same or lead to one that is not.
    different: HashSet<usize>,
    /// The references to pages, from the place that has them.
    to_pages: Vec<(usize, Pair)>,
}

impl Trial {
    pub(super) fn of(older: &[Page], newer: &[Page]) -> Self {
        let ids = |pages: &[Page]| pages.iter().map(|page| page.id).collect();
        Self {
            older: ids(older),
            newer: ids(newer),
            links: Vec::new(),
            different: HashSet::new(),
            to_pages: Vec::new(),
        }
    }

    /// Whether a pair has a page, which is noted to be judged once all have their partners.
    pub(super) fn leads_to_a_page(&mut self, place: Option<usize>, pair: Pair) -> bool {
        let (one, other) = pair;
        let is_page =
            one.is_some_and(|one| self.older.contains(&one)) || self.newer.contains(&other);
        if is_page {
            self.to_pages.extend(place.map(|place| (place, pair)));
        }
        is_page
    }

    pub(super) fn link(&mut self, from: Option<usize>, to: usize) {
        self.links.extend(from.map(|from| (from, to)));
    }

    pub(super) fn differ(&mut self, place: Option<usize>) {
        self.different.extend(place);
    }

    /// Makes different what leads to something different by the links from the index `new` on.
    fn spread(&mut self, new: usize) {
        let mut back: HashMap<usize, Vec<usize>> = HashMap::new();
        for (from, to) in &self.links[new..] {
            back.entry(*to).or_default().push(*from);
        }
        let reached = back.keys().filter(|to| self.different.contains(to));
        let mut reached: Vec<usize> = reached.copied().collect();
        while let Some(to) = reached.pop() {
            for from in back.get(&to).into_iter().flatten() {
                if self.different.insert(*from) {
                    reached.push(*from);
                }
            }
        }
    }
}

impl Comparison<'_, '_, ()> {
    /// Compares what two pages show, and gives the place where it noted the result.
    pub(super) fn show_the_same(
        &mut self,
        one: &Page,
        other: &Page,
    ) -> Result<(usize, bool), PdfError> {
        let place = self.places.len();
        self.places.push(Place {
            id: None,
            from: None,
            steps: Vec::new(),
        });
        let links = self.trial.as_ref().map_or(0, |trial| trial.links.len());
        for ((key, one), other) in SHOWN.iter().zip(&one.shown).zip(&other.shown) {
            self.at = At {
                place: Some(place),
                steps: vec![Step::Key(key.as_bytes().to_vec())],
                names: false,
                holder: (None, 0),
            };
            self.entry(one.as_deref(), other.as_deref())?;
        }
        self.drain()?;
        if let Some(trial) = &mut self.trial {
            trial.spread(links);
        }
        Ok((place, !self.is_different(place)))
    }

    pub(super) fn is_different(&self, place: usize) -> bool {
        let trial = self.trial.as_ref();
        trial.is_some_and(|trial| trial.different.contains(&place))
    }

    /// Judges the references to pages met, now that each has its partner.
    pub(super) fn judge_references(&mut self, relation: impl Fn(Pair) -> Relation) {
        let Some(trial) = &mut self.trial else {
            return;
        };
        let to_pages = std::mem::take(&mut trial.to_pages).into_iter();
        let others = to_pages.filter(|(_, pair)| relation(*pair) != Relation::Same);
        trial.different.extend(others.map(|(place, _)| place));
        trial.spread(0);
    }
}
