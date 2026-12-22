//! What leads to each object, for those that several others share.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use super::{Apart, At, Comparison, Difference};
use crate::pdf::PdfError;
use crate::pdf::object::Id;
use crate::pdf::reader::Reader;

/// The newer objects of a comparison and all that refer to each.
pub(crate) struct Leads {
    ids: Vec<Option<Id>>,
    /// By the index of the place of a pair, those of the pairs that refer to it.
    back: HashMap<usize, Vec<usize>>,
}

impl Leads {
    /// The closest objects of the newer PDF that are an end, by every way that leads to `difference`.
    pub(crate) fn ends<P>(
        &self,
        reader: &Reader<'_>,
        difference: &Difference<P>,
        is_end: impl Fn(&Id) -> bool,
    ) -> Result<Vec<Id>, PdfError> {
        if let Some(holder) = difference.spot.holder.filter(&is_end) {
            return Ok(vec![holder]);
        }
        let mut ends = Vec::new();
        let mut pending = Vec::from_iter(difference.place);
        let mut seen: HashSet<usize> = pending.iter().copied().collect();
        while let Some(place) = pending.pop() {
            if let Some(id) = self.ids[place].filter(&is_end) {
                ends.push(id);
                continue;
            }
            let back = self.back.get(&place).map_or(&[][..], Vec::as_slice);
            reader.budget.spend(size_of_val(back))?;
            pending.extend(back.iter().filter(|from| seen.insert(**from)));
        }
        Ok(ends)
    }
}

impl<P: Copy + Ord> Comparison<'_, '_, P> {
    /// Compares what was set apart, each part after those before it.
    pub(super) fn compare_apart(&mut self) -> Result<(), PdfError> {
        let shared = self.places.len();
        let mut roots: BTreeMap<P, Vec<(At, Vec<usize>)>> = BTreeMap::new();
        while let Some((part, values)) = self.apart.pop_first() {
            self.part = Some(part);
            for Apart { one, other, at } in values {
                self.at = at.clone();
                let links = self.links.len();
                self.entry(one.as_ref(), other.as_ref())?;
                let met = self.links[links..].iter().map(|(_, to)| *to);
                let met = met.filter(|to| *to >= shared).collect();
                roots.entry(part).or_default().push((at, met));
            }
            self.drain()?;
        }
        self.tell_all_parts(shared, roots)
    }

    /// Notes a difference in each part that leads to one that was met in another. The pairs from the
    /// place `shared` on were met only in parts.
    fn tell_all_parts(
        &mut self,
        shared: usize,
        roots: BTreeMap<P, Vec<(At, Vec<usize>)>>,
    ) -> Result<(), PdfError> {
        let places = self.differences.iter().filter_map(|found| found.place);
        let mut pending: Vec<usize> = places.filter(|place| *place >= shared).collect();
        if pending.is_empty() {
            return Ok(());
        }
        let mut different = vec![false; self.places.len()];
        let back = self.back();
        while let Some(place) = pending.pop() {
            if !std::mem::replace(&mut different[place], true) {
                let from = back.get(&place).into_iter().flatten();
                pending.extend(from.filter(|from| **from >= shared));
            }
        }
        let told: BTreeSet<P> = self.differences.iter().filter_map(|one| one.part).collect();
        for (part, values) in roots {
            if told.contains(&part) || !self.rules.is_whole(&part) {
                continue;
            }
            let leads = |(_, met): &(At, Vec<usize>)| met.iter().any(|place| different[*place]);
            if let Some((at, _)) = values.into_iter().find(leads) {
                self.part = Some(part);
                self.at = at;
                self.differ()?;
            }
        }
        // Those just noted go with the others of the same part.
        self.differences.sort_by_key(|difference| difference.part);
        Ok(())
    }

    fn back(&self) -> HashMap<usize, Vec<usize>> {
        let mut back: HashMap<usize, Vec<usize>> = HashMap::new();
        for (from, to) in &self.links {
            back.entry(*to).or_default().push(*from);
        }
        back
    }

    pub(super) fn leads(&self) -> Leads {
        Leads {
            ids: self.places.iter().map(|place| place.id).collect(),
            back: self.back(),
        }
    }
}
