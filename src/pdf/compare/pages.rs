//! Which page of the older PDF each one of the newer is, whatever their numbers and order.

use std::collections::{HashMap, HashSet, VecDeque};

use super::fingerprint::Fingerprints;
use super::tree::{self, OF_PAGE, Page, SHOWN, Tree};
use super::trial::Trial;
use super::{Comparison, Pair, Rules};
use crate::pdf::PdfError;
use crate::pdf::object::Id;
use crate::pdf::reader::Reader;
use crate::pdf::spot::{Spot, Step};

/// The pages that are not in both PDFs as they were, by their indices.
pub(crate) struct Pages {
    /// In the newer PDF; one that moved is removed and added.
    pub(crate) added: Vec<usize>,
    /// In the older PDF.
    pub(crate) removed: Vec<usize>,
    /// In the newer PDF.
    pub(crate) altered: Vec<usize>,
    /// The index in the older PDF of each page of the newer that was there.
    pub(crate) paired: Vec<Option<usize>>,
    pub(crate) partners: Partners,
}

/// What a reference in both PDFs leads to, as far as the page tree tells.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Relation {
    /// To no page, or to the same one.
    Same,
    Other,
    /// It led to a page that is gone.
    Gone,
}

/// The pages and the nodes of both page trees, each with the one it is in the other.
pub(crate) struct Partners {
    older: HashMap<Id, Option<Id>>,
    newer: HashMap<Id, Option<Id>>,
    roots: Pair,
    /// The pairs to compare and the steps to them from the root.
    pairs: Vec<(Pair, Vec<Step>)>,
    pages: Vec<Id>,
    nodes: Vec<Id>,
}

/// `None` if one of the page trees has a fault that readers may take in different ways.
pub(crate) fn pages(older: &Reader<'_>, newer: &Reader<'_>) -> Result<Option<Pages>, PdfError> {
    let (Some(one), Some(other)) = (tree::read(older)?, tree::read(newer)?) else {
        return Ok(None);
    };
    let rules = Rules::default();
    let mut comparison = Comparison::new(older, newer, &rules);
    comparison.trial = Some(Trial::of(&one.pages, &other.pages));
    let mut pairing = Pairing {
        partners: vec![None; other.pages.len()],
        paired: vec![false; one.pages.len()],
        older: &one.pages,
        newer: &other.pages,
        comparison,
    };
    pairing.pair_equal()?;
    pairing.pair_by_number();
    let moved = pairing.moved();
    pairing.pair_by_position(&moved);
    let mut places = Vec::new();
    for (at, partner) in pairing.partners.iter().enumerate() {
        if let Some(partner) = partner.filter(|_| !moved.contains(&at)) {
            let (one, other) = (&one.pages[partner], &other.pages[at]);
            places.push((at, pairing.comparison.show_the_same(one, other)?.0));
        }
    }
    let partners = Partners::new(&one, &other, &pairing.partners);
    let relation = |(one, other)| partners.relation(one, other);
    pairing.comparison.judge_references(relation);
    let altered = places.into_iter();
    let altered = altered.filter(|(_, place)| pairing.comparison.is_different(*place));
    let altered = altered.map(|(at, _)| at).collect();

    let unpaired = |at: &usize| pairing.partners[*at].is_none() || moved.contains(at);
    let added = (0..other.pages.len()).filter(unpaired).collect();
    let mut removed: Vec<_> = (0..one.pages.len())
        .filter(|at| !pairing.paired[*at])
        .collect();
    removed.extend(moved.iter().filter_map(|at| pairing.partners[*at]));
    removed.sort_unstable();
    Ok(Some(Pages {
        added,
        removed,
        altered,
        paired: pairing.partners,
        partners,
    }))
}

struct Pairing<'t, 'r, 'p> {
    older: &'t [Page],
    newer: &'t [Page],
    /// The index in the older PDF of each page of the newer.
    partners: Vec<Option<usize>>,
    /// Whether each page of the older has a partner.
    paired: Vec<bool>,
    comparison: Comparison<'r, 'p, ()>,
}

impl Pairing<'_, '_, '_> {
    fn pair(&mut self, one: usize, other: usize) {
        self.partners[other] = Some(one);
        self.paired[one] = true;
    }

    fn pair_if_equal(&mut self, one: usize, other: usize) -> Result<bool, PdfError> {
        let pages = (&self.older[one], &self.newer[other]);
        let (_, equal) = self.comparison.show_the_same(pages.0, pages.1)?;
        if equal {
            self.pair(one, other);
        }
        Ok(equal)
    }

    /// The pages without a partner of each PDF.
    fn left(&self) -> (Vec<usize>, Vec<usize>) {
        let older = (0..self.older.len()).filter(|at| !self.paired[*at]);
        let newer = (0..self.newer.len()).filter(|at| self.partners[*at].is_none());
        (older.collect(), newer.collect())
    }

    /// Pairs the pages that show the same: those before and after what changed, then those with the
    /// same number and at last those that moved to another.
    fn pair_equal(&mut self) -> Result<(), PdfError> {
        let (count, other) = (self.older.len(), self.newer.len());
        let common = count.min(other);
        let mut front = 0;
        while front < common && self.pair_if_equal(front, front)? {
            front += 1;
        }
        let mut back = 1;
        while front + back <= common && self.pair_if_equal(count - back, other - back)? {
            back += 1;
        }
        for (one, other) in self.with_the_same_number() {
            self.pair_if_equal(one, other)?;
        }
        let (older, newer) = self.left();
        let ids = |pages: &[Page], left: &[usize]| -> Vec<Id> {
            left.iter().map(|at| pages[*at].id).collect()
        };
        // Altered in place, so there is no other to look for.
        if older.is_empty() || ids(self.older, &older) == ids(self.newer, &newer) {
            return Ok(());
        }
        let mut alike: HashMap<u64, VecDeque<usize>> = HashMap::new();
        let mut fingerprints = Fingerprints::new(self.comparison.older);
        for one in older {
            let fingerprint = fingerprints.page(&self.older[one])?;
            alike.entry(fingerprint).or_default().push_back(one);
        }
        let mut fingerprints = Fingerprints::new(self.comparison.newer);
        for other in newer {
            let fingerprint = fingerprints.page(&self.newer[other])?;
            let next = alike.get_mut(&fingerprint).and_then(VecDeque::pop_front);
            if let Some(one) = next {
                self.pair_if_equal(one, other)?;
            }
        }
        Ok(())
    }

    fn with_the_same_number(&self) -> Vec<(usize, usize)> {
        let (older, newer) = self.left();
        let older: HashMap<Id, usize> = older.iter().map(|at| (self.older[*at].id, *at)).collect();
        let pairs = newer.into_iter();
        pairs
            .filter_map(|at| Some((*older.get(&self.newer[at].id)?, at)))
            .collect()
    }

    fn pair_by_number(&mut self) {
        for (one, other) in self.with_the_same_number() {
            self.pair(one, other);
        }
    }

    /// The pages of the newer PDF out of the longest run in which no page changes its order.
    fn moved(&self) -> HashSet<usize> {
        // The end of the best run of each length, and what comes before each page in its run.
        let mut ends: Vec<(usize, usize)> = Vec::new();
        let mut before = HashMap::new();
        for (at, partner) in self.partners.iter().enumerate() {
            let Some(partner) = *partner else {
                continue;
            };
            let length = ends.partition_point(|(end, _)| *end < partner);
            before.insert(at, length.checked_sub(1).map(|last| ends[last].1));
            match ends.get_mut(length) {
                Some(end) => *end = (partner, at),
                None => ends.push((partner, at)),
            }
        }
        let mut next = ends.last().map(|(_, at)| *at);
        while let Some(at) = next {
            next = before.remove(&at).flatten();
        }
        before.into_keys().collect()
    }

    /// Pairs in order the pages left between two others that did not move.
    fn pair_by_position(&mut self, moved: &HashSet<usize>) {
        let still = |at: &usize| self.partners[*at].is_some() && !moved.contains(at);
        let still: Vec<usize> = (0..self.newer.len()).filter(still).collect();
        let (older, newer) = self.left();
        let (mut older, mut newer) = (older.into_iter().peekable(), newer.into_iter().peekable());
        let ends = still.iter().map(|at| (self.partners[*at], *at));
        let last = (None, self.newer.len());
        for (one, other) in ends.chain([last]).collect::<Vec<_>>() {
            let one = one.unwrap_or(self.older.len());
            loop {
                let pair = (
                    older.next_if(|at| *at < one),
                    newer.next_if(|at| *at < other),
                );
                match pair {
                    (Some(one), Some(other)) => self.pair(one, other),
                    (None, None) => break,
                    _ => {}
                }
            }
        }
    }
}

impl Partners {
    fn new(older: &Tree, newer: &Tree, pages: &[Option<usize>]) -> Self {
        let ids = |tree: &Tree| -> HashMap<Id, Option<Id>> {
            let pages = tree.pages.iter().map(|page| page.id);
            let nodes = tree.nodes.iter().map(|node| node.id);
            pages.chain(nodes).map(|id| (id, None)).collect()
        };
        let mut partners = Self {
            older: ids(older),
            newer: ids(newer),
            roots: (Some(older.root), newer.root),
            pairs: Vec::new(),
            pages: newer.pages.iter().map(|page| page.id).collect(),
            nodes: newer.nodes.iter().map(|node| node.id).collect(),
        };
        partners.join(older.root, newer.root);
        let known: HashSet<Id> = older.nodes.iter().map(|node| node.id).collect();
        for node in &newer.nodes {
            let same = known.contains(&node.id) && partners.older[&node.id].is_none();
            let same = same && partners.newer[&node.id].is_none();
            if same {
                partners.join(node.id, node.id);
            }
            if node.id != newer.root && (same || node.more) {
                let pair = (same.then_some(node.id), node.id);
                partners.pairs.push((pair, node.steps.clone()));
            }
        }
        for (page, partner) in newer.pages.iter().zip(pages) {
            if let Some(partner) = partner {
                let partner = older.pages[*partner].id;
                partners.join(partner, page.id);
                let pair = (Some(partner), page.id);
                partners.pairs.push((pair, page.steps.clone()));
            }
        }
        partners
    }

    fn join(&mut self, one: Id, other: Id) {
        self.older.insert(one, Some(other));
        self.newer.insert(other, Some(one));
    }

    pub(super) fn relation(&self, one: Option<Id>, other: Id) -> Relation {
        let now = one.and_then(|one| self.older.get(&one));
        match (now, self.newer.get(&other)) {
            (_, Some(was)) if one.is_some() && *was == one => Relation::Same,
            (_, Some(_)) | (Some(Some(_)), None) => Relation::Other,
            (Some(None), None) => Relation::Gone,
            (None, None) => Relation::Same,
        }
    }

    pub(super) fn knows(&self, id: Id) -> bool {
        self.newer.contains_key(&id)
    }

    pub(super) fn under(&self, pair: Pair) -> &[(Pair, Vec<Step>)] {
        if pair == self.roots { &self.pairs } else { &[] }
    }

    /// What the pairing of the pages has already told.
    pub(super) fn explained(&self) -> Vec<Spot> {
        let of_page = OF_PAGE.into_iter().chain(SHOWN);
        let pages = self
            .pages
            .iter()
            .map(|id| (id, of_page.clone().collect::<Vec<_>>()));
        let nodes = self.nodes.iter().map(|id| (id, tree::of_node().collect()));
        let spots = pages.chain(nodes);
        let spots = spots.flat_map(|(id, keys)| keys.into_iter().map(|key| Spot::entry(*id, key)));
        spots.collect()
    }
}
