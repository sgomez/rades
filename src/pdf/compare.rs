//! What differs between two states of a PDF, object by object (ADR-0009).

mod fingerprint;
mod leads;
mod marks;
mod pages;
mod rules;
mod streams;
mod tree;
mod trial;

use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

use super::object::{Dict, Id, Object};
use super::reader::{Found, Reader};
use super::spot::{Spot, Step};
use super::{MAX_NESTING, PdfError};
pub(crate) use leads::Leads;
pub(crate) use marks::{Mark, Marks, same_values};
use pages::Relation;
pub(crate) use pages::pages;
use rules::Rule;
pub(crate) use rules::Rules;
use streams::CODING;
use trial::Trial;

/// Something that differs.
pub(crate) struct Difference<P> {
    /// The part it was set apart in, if any.
    pub(crate) part: Option<P>,
    /// The keys and indices that lead to it.
    pub(crate) path: Vec<String>,
    /// Where it is in the newer PDF.
    pub(crate) spot: Spot,
    /// The index of the place of the pair it is in.
    place: Option<usize>,
}

/// What differs in the objects that the trailers of both PDFs reach from `entry`, which may be
/// missing, but for what the `rules` explain, and what leads to each object.
pub(crate) fn compare<P: Copy + Ord>(
    older: &Reader<'_>,
    newer: &Reader<'_>,
    entry: &str,
    rules: &Rules<P>,
) -> Result<(Vec<Difference<P>>, Leads), PdfError> {
    let mut comparison = Comparison::new(older, newer, rules);
    let one = older.pdf.trailer.get(entry)?;
    let other = newer.pdf.trailer.get(entry)?;
    comparison.entry(one, other)?;
    comparison.drain()?;
    // Last, so that they hide nothing that is reached in another way.
    comparison.compare_apart()?;
    let leads = comparison.leads();
    Ok((comparison.differences, leads))
}

/// Where a pair of objects was first met.
struct Place {
    /// The newer object, `None` for a whole page.
    id: Option<Id>,
    /// The index of the place of the pair that refers to them.
    from: Option<usize>,
    /// The steps from there.
    steps: Vec<Step>,
}

/// Where the values being compared are.
#[derive(Clone, Default)]
struct At {
    /// The place of the pair that holds them.
    place: Option<usize>,
    /// The steps from it.
    steps: Vec<Step>,
    /// Whether what led to the pair names annotations or fields, as the items of an array do then.
    names: bool,
    /// The object of the newer PDF that holds them, and how many steps lead to it.
    holder: (Option<Id>, usize),
}

impl At {
    fn holder(&self) -> (Option<Id>, &[Step]) {
        let (id, from) = self.holder;
        (id, &self.steps[from..])
    }
}

/// Two references, of which the older one may be missing.
type Pair = (Option<Id>, Id);

/// Two values left for the end.
struct Apart {
    one: Option<Object>,
    other: Option<Object>,
    at: At,
}

struct Comparison<'r, 'p, P> {
    older: &'r Reader<'p>,
    newer: &'r Reader<'p>,
    rules: &'r Rules<P>,
    marks: Option<&'r Marks>,
    /// The pairs of references met, which are visited once for each `names` of [`At`], and their
    /// places.
    seen: HashMap<(Pair, bool), usize>,
    queue: VecDeque<((Pair, bool), usize)>,
    apart: BTreeMap<P, Vec<Apart>>,
    /// The part being compared.
    part: Option<P>,
    places: Vec<Place>,
    /// Each place and one that it leads to.
    links: Vec<(usize, usize)>,
    /// Whether the dictionary being compared is an action that hides what its `/T` names.
    hides: bool,
    at: At,
    differences: Vec<Difference<P>>,
    /// What it notes instead of the differences when it only tells which pages are the same.
    trial: Option<Trial>,
}

impl<'r, 'p, P: Copy + Ord> Comparison<'r, 'p, P> {
    fn new(older: &'r Reader<'p>, newer: &'r Reader<'p>, rules: &'r Rules<P>) -> Self {
        Self {
            older,
            newer,
            rules,
            marks: None,
            seen: HashMap::new(),
            queue: VecDeque::new(),
            apart: BTreeMap::new(),
            part: None,
            places: Vec::new(),
            links: Vec::new(),
            hides: false,
            at: At::default(),
            differences: Vec::new(),
            trial: None,
        }
    }

    /// Compares the pairs met, in order of distance, so that each object has the shortest path.
    fn drain(&mut self) -> Result<(), PdfError> {
        while let Some(((pair, names), place)) = self.queue.pop_front() {
            let (one, other) = pair;
            self.at = At {
                place: Some(place),
                steps: Vec::new(),
                names,
                holder: (Some(other), 0),
            };
            let other = Object::Ref(other);
            let other = self.newer.find(&other)?;
            match one.map(Object::Ref) {
                Some(one) => self.found(&self.older.find(&one)?, &other)?,
                None => self.with_nothing(&other)?,
            }
            for (pair, steps) in self.rules.under(pair) {
                self.at = At {
                    place: Some(place),
                    steps: steps.clone(),
                    names: false,
                    holder: (None, 0),
                };
                self.visit(*pair)?;
            }
        }
        Ok(())
    }

    fn meet(&mut self, one: Option<Id>, other: Id) -> Result<(), PdfError> {
        if one.is_some_and(|one| self.rules.judged.contains(&(one, other))) {
            return Ok(());
        }
        let place = self.at.place;
        let trial = self.trial.as_mut();
        if trial.is_some_and(|trial| trial.leads_to_a_page(place, (one, other))) {
            return Ok(());
        }
        match self.rules.relation(one, other) {
            Relation::Other => self.differ(),
            // It goes with the page.
            Relation::Gone if *self.newer.follow(&Object::Ref(other))? == Object::Null => Ok(()),
            Relation::Same | Relation::Gone => self.visit((one, other)),
        }
    }

    /// Leaves a pair to be compared, if it was not met.
    fn visit(&mut self, pair: Pair) -> Result<(), PdfError> {
        let met = (pair, self.marks.is_some() && self.names_one());
        let place = match self.seen.entry(met) {
            Entry::Occupied(place) => *place.get(),
            Entry::Vacant(new) => {
                let size = self.at.steps.iter().map(Step::size).sum();
                self.newer.budget.spend(size)?;
                let place = *new.insert(self.places.len());
                self.queue.push_back((met, place));
                self.places.push(Place {
                    id: Some(pair.1),
                    from: self.at.place,
                    steps: self.at.steps.clone(),
                });
                place
            }
        };
        match (&mut self.trial, self.at.place) {
            (Some(trial), from) => trial.link(from, place),
            (None, Some(from)) => {
                self.newer.budget.spend(size_of::<(usize, usize)>())?;
                self.links.push((from, place));
            }
            (None, None) => {}
        }
        Ok(())
    }

    fn values(&mut self, one: &Object, other: &Object) -> Result<(), PdfError> {
        if let (&Object::Ref(one), &Object::Ref(other)) = (one, other) {
            return match self.marked(one, other)? {
                None => self.meet(Some(one), other),
                Some(true) => Ok(()),
                Some(false) => self.differ(),
            };
        }
        if matches!(other, Object::Ref(id) if self.rules.in_page_tree(*id)) {
            return self.differ();
        }
        let holder = self.at.holder;
        if let Object::Ref(id) = other {
            self.at.holder = (Some(*id), self.at.steps.len());
        }
        let one = self.older.find(one)?;
        let other = self.newer.find(other)?;
        self.found(&one, &other)?;
        self.at.holder = holder;
        Ok(())
    }

    /// Two values of which one may be missing, which is the same as null.
    fn entry(&mut self, one: Option<&Object>, other: Option<&Object>) -> Result<(), PdfError> {
        match (one, other) {
            (Some(one), Some(other)) => self.values(one, other),
            (Some(one), None) if *self.older.follow(one)? != Object::Null => self.differ(),
            (None, Some(other)) if *self.newer.follow(other)? != Object::Null => self.added(other),
            _ => Ok(()),
        }
    }

    /// A value that the older PDF does not have.
    fn added(&mut self, other: &Object) -> Result<(), PdfError> {
        let (holder, steps) = match other {
            Object::Ref(id) => (Some(*id), &[][..]),
            _ => self.at.holder(),
        };
        match other {
            _ if !self.rules.reach_into(holder, steps) => self.differ(),
            Object::Ref(id) => self.meet(None, *id),
            _ => self.with_nothing(&self.newer.find(other)?),
        }
    }

    /// A new value of which the rules know some: the rest differs from an empty one.
    fn with_nothing(&mut self, other: &Found<'_>) -> Result<(), PdfError> {
        match &*other.object {
            Object::Dict(dict) if other.data.is_none() => self.dicts(&Dict::default(), dict, &[]),
            Object::Array(items) => self.arrays(&[], items),
            _ => self.differ(),
        }
    }

    fn found(&mut self, one: &Found<'_>, other: &Found<'_>) -> Result<(), PdfError> {
        // References and direct objects that alternate may never meet as a pair.
        if self.at.steps.len() > MAX_NESTING {
            return Err(PdfError::Limit("the nesting of objects"));
        }
        match (&*one.object, &*other.object) {
            (Object::Dict(a), Object::Dict(b)) => match (one.data, other.data) {
                (None, None) => self.dicts(a, b, &[]),
                (Some(_), Some(_)) => {
                    self.streams(one, other)?;
                    self.dicts(a, b, &CODING)
                }
                _ => self.differ(),
            },
            (Object::Array(one), Object::Array(other)) => self.arrays(one, other),
            (one, other) if same(one, other) => Ok(()),
            _ => self.differ(),
        }
    }

    fn dicts(&mut self, one: &Dict, other: &Dict, except: &[&str]) -> Result<(), PdfError> {
        let hides = self.marks.is_some() && self.is_hide(one, other)?;
        let outer = std::mem::replace(&mut self.hides, hides);
        // Readers disagree on which value of a repeated key counts, so all do.
        let mut entries: BTreeMap<&[u8], [Vec<&Object>; 2]> = BTreeMap::new();
        for (side, dict) in [one, other].into_iter().enumerate() {
            for (key, value) in dict.entries() {
                entries.entry(key).or_default()[side].push(value);
            }
        }
        for (key, [one, other]) in entries {
            if except.iter().any(|except| except.as_bytes() == key) {
                continue;
            }
            self.at.steps.push(Step::Key(key.to_vec()));
            for i in 0..one.len().max(other.len()) {
                let (one, other) = (one.get(i).copied(), other.get(i).copied());
                let (holder, steps) = self.at.holder();
                match self.rules.get(holder, steps) {
                    None => self.entry(one, other)?,
                    Some(Rule::Explained) => {}
                    Some(Rule::Apart(part)) => self.leave(*part, one, other)?,
                }
            }
            self.at.steps.pop();
        }
        self.hides = outer;
        Ok(())
    }

    fn leave(
        &mut self,
        part: P,
        one: Option<&Object>,
        other: Option<&Object>,
    ) -> Result<(), PdfError> {
        let size = [one, other].into_iter().flatten().map(Object::size).sum();
        self.newer.budget.spend(size)?;
        self.apart.entry(part).or_default().push(Apart {
            one: one.cloned(),
            other: other.cloned(),
            at: self.at.clone(),
        });
        Ok(())
    }

    /// The items of an array of the newer PDF that no rule explains, with their indices.
    fn unexplained<'o>(&mut self, one: &[Object], other: &'o [Object]) -> Vec<(usize, &'o Object)> {
        let mut items: Vec<_> = other.iter().enumerate().collect();
        let (holder, steps) = self.at.holder();
        if !self.rules.reach_into(holder, steps) {
            return items;
        }
        let older: HashSet<Id> = one.iter().filter_map(id).collect();
        items.retain(|(index, item)| {
            self.at.steps.push(Step::Index(*index));
            let (holder, steps) = self.at.holder();
            let explained = matches!(self.rules.get(holder, steps), Some(Rule::Explained));
            self.at.steps.pop();
            !explained || id(item).is_some_and(|id| older.contains(&id))
        });
        items
    }

    /// The items of an array of the older PDF but those that the rules let it lose.
    fn kept<'o>(&self, one: &'o [Object], other: &[Object]) -> Vec<&'o Object> {
        let lost = &self.rules.lost;
        let goes = |item: &Object| matches!(item, Object::Ref(id) if lost.contains(id));
        if !one.iter().any(goes) {
            return one.iter().collect();
        }
        let still: HashSet<Id> = other.iter().filter_map(id).collect();
        let kept = |item: &&Object| !goes(item) || id(item).is_some_and(|id| still.contains(&id));
        one.iter().filter(kept).collect()
    }

    /// What both arrays start and end with is paired first, so that an item more or less in the
    /// middle does not make the others differ.
    fn arrays(&mut self, one: &[Object], other: &[Object]) -> Result<(), PdfError> {
        let older = self.kept(one, other);
        let other = self.unexplained(one, other);
        let one = &older[..];
        let common = one.len().min(other.len());
        let equal = |(one, (_, other)): &(&&Object, &(usize, &Object))| *one == other;
        let front = one.iter().zip(&other).take_while(equal).count();
        let ends = one.iter().rev().zip(other.iter().rev());
        let back = ends.take(common - front).take_while(equal).count();
        let paired = common - back;
        for i in 0..paired {
            self.item(other[i].0, one[i], other[i].1)?;
        }
        for i in paired..one.len().max(other.len()) - back {
            let at = other.get(i).map_or(i, |(at, _)| *at);
            self.at.steps.push(Step::Index(at));
            self.differ()?;
            self.at.steps.pop();
        }
        for i in (1..=back).rev() {
            let (at, item) = other[other.len() - i];
            self.item(at, one[one.len() - i], item)?;
        }
        Ok(())
    }

    fn item(&mut self, index: usize, one: &Object, other: &Object) -> Result<(), PdfError> {
        self.at.steps.push(Step::Index(index));
        self.values(one, other)?;
        self.at.steps.pop();
        Ok(())
    }

    /// Notes that the values being compared are not the same.
    fn differ(&mut self) -> Result<(), PdfError> {
        if let Some(trial) = &mut self.trial {
            trial.differ(self.at.place);
            return Ok(());
        }
        let (holder, spot) = self.at.holder();
        let spot = Spot {
            holder,
            steps: spot.to_vec(),
        };
        let mut parts = vec![&self.at.steps];
        let mut next = self.at.place;
        while let Some(place) = next {
            let Place { from, steps, .. } = &self.places[place];
            let size: usize = steps.iter().map(Step::size).sum();
            self.newer.budget.spend(size)?;
            parts.push(steps);
            next = *from;
        }
        let steps = parts.into_iter().rev().flatten();
        self.differences.push(Difference {
            part: self.part,
            path: steps.map(Step::text).collect(),
            spot,
            place: self.at.place,
        });
        Ok(())
    }
}

fn id(object: &Object) -> Option<Id> {
    match object {
        Object::Ref(id) => Some(*id),
        _ => None,
    }
}

/// Whether two objects that hold no others stand for the same.
fn same(one: &Object, other: &Object) -> bool {
    match (decimal(one), decimal(other)) {
        (Some(one), Some(other)) => one == other,
        _ => one == other,
    }
}

/// The sign, the integer and the fraction of a number, without the zeros that say nothing.
fn decimal(object: &Object) -> Option<(bool, Vec<u8>, Vec<u8>)> {
    let written = match object {
        Object::Int(number) => number.to_string().into_bytes(),
        Object::Real(written) => written.clone(),
        _ => return None,
    };
    let negative = written.starts_with(b"-");
    let mut parts = written.split(|b| *b == b'.');
    let integer = parts.next().unwrap_or_default().iter().copied();
    let integer: Vec<u8> = integer
        .skip_while(|b| matches!(b, b'+' | b'-' | b'0'))
        .collect();
    let mut fraction = parts.next().unwrap_or_default().to_vec();
    while fraction.last() == Some(&b'0') {
        fraction.pop();
    }
    let zero = integer.is_empty() && fraction.is_empty();
    Some((negative && !zero, integer, fraction))
}
