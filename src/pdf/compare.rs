//! What differs between two states of a PDF, object by object (ADR-0009).

mod streams;

use std::collections::{BTreeMap, HashSet, VecDeque};

use super::object::{Dict, Id, Object};
use super::reader::{Found, Reader};
use super::{MAX_NESTING, PdfError};
use streams::CODING;

/// The paths of keys and indices to what differs in the objects that the trailers of both PDFs reach
/// from `entry`, which may be missing.
pub(crate) fn compare(
    older: &Reader<'_>,
    newer: &Reader<'_>,
    entry: &str,
) -> Result<Vec<Vec<String>>, PdfError> {
    let mut comparison = Comparison {
        older,
        newer,
        seen: HashSet::new(),
        queue: VecDeque::new(),
        places: Vec::new(),
        place: None,
        steps: Vec::new(),
        differences: Vec::new(),
    };
    let one = older.pdf.trailer.get(entry)?;
    let other = newer.pdf.trailer.get(entry)?;
    comparison.entry(one, other)?;
    // In order of distance, so that each object has the shortest path.
    while let Some(((one, other), place)) = comparison.queue.pop_front() {
        comparison.place = Some(place);
        let (one, other) = (Object::Ref(one), Object::Ref(other));
        comparison.found(&older.find(&one)?, &newer.find(&other)?)?;
    }
    Ok(comparison.differences)
}

#[derive(Clone)]
enum Step {
    Key(Vec<u8>),
    Index(usize),
}

impl Step {
    fn size(&self) -> usize {
        let key = match self {
            Self::Key(key) => key.len(),
            Self::Index(_) => 0,
        };
        size_of::<Self>() + key
    }

    fn text(&self) -> String {
        match self {
            Self::Key(key) => String::from_utf8_lossy(key).into_owned(),
            Self::Index(index) => index.to_string(),
        }
    }
}

/// Where a pair of objects was first met.
struct Place {
    /// The index of the place of the pair that refers to them.
    from: Option<usize>,
    /// The steps from there.
    steps: Vec<Step>,
}

struct Comparison<'r, 'p> {
    older: &'r Reader<'p>,
    newer: &'r Reader<'p>,
    /// The pairs of references met, which are visited once.
    seen: HashSet<(Id, Id)>,
    queue: VecDeque<((Id, Id), usize)>,
    places: Vec<Place>,
    /// The place of the pair being compared.
    place: Option<usize>,
    /// The steps from it to the values being compared.
    steps: Vec<Step>,
    differences: Vec<Vec<String>>,
}

impl Comparison<'_, '_> {
    fn values(&mut self, one: &Object, other: &Object) -> Result<(), PdfError> {
        if let (&Object::Ref(one), &Object::Ref(other)) = (one, other) {
            if self.seen.insert((one, other)) {
                let size = self.steps.iter().map(Step::size).sum();
                self.newer.budget.spend(size)?;
                self.queue.push_back(((one, other), self.places.len()));
                self.places.push(Place {
                    from: self.place,
                    steps: self.steps.clone(),
                });
            }
            return Ok(());
        }
        let one = self.older.find(one)?;
        let other = self.newer.find(other)?;
        self.found(&one, &other)
    }

    /// Two values of which one may be missing, which is the same as null.
    fn entry(&mut self, one: Option<&Object>, other: Option<&Object>) -> Result<(), PdfError> {
        match (one, other) {
            (Some(one), Some(other)) => self.values(one, other),
            (Some(one), None) if *self.older.follow(one)? != Object::Null => self.differ(),
            (None, Some(other)) if *self.newer.follow(other)? != Object::Null => self.differ(),
            _ => Ok(()),
        }
    }

    fn found(&mut self, one: &Found<'_>, other: &Found<'_>) -> Result<(), PdfError> {
        // References and direct objects that alternate may never meet as a pair.
        if self.steps.len() > MAX_NESTING {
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
            self.steps.push(Step::Key(key.to_vec()));
            for i in 0..one.len().max(other.len()) {
                self.entry(one.get(i).copied(), other.get(i).copied())?;
            }
            self.steps.pop();
        }
        Ok(())
    }

    /// What both arrays start and end with is paired first, so that an item more or less in the
    /// middle does not make the others differ.
    fn arrays(&mut self, one: &[Object], other: &[Object]) -> Result<(), PdfError> {
        let common = one.len().min(other.len());
        let equal = |(one, other): &(&Object, &Object)| one == other;
        let front = one.iter().zip(other).take_while(equal).count();
        let ends = one.iter().rev().zip(other.iter().rev());
        let back = ends.take(common - front).take_while(equal).count();
        let paired = common - back;
        for i in 0..paired {
            self.item(i, &one[i], &other[i])?;
        }
        for i in paired..one.len().max(other.len()) - back {
            self.steps.push(Step::Index(i));
            self.differ()?;
            self.steps.pop();
        }
        for i in (1..=back).rev() {
            let (one, at) = (&one[one.len() - i], other.len() - i);
            self.item(at, one, &other[at])?;
        }
        Ok(())
    }

    fn item(&mut self, index: usize, one: &Object, other: &Object) -> Result<(), PdfError> {
        self.steps.push(Step::Index(index));
        self.values(one, other)?;
        self.steps.pop();
        Ok(())
    }

    /// Notes that the values being compared are not the same.
    fn differ(&mut self) -> Result<(), PdfError> {
        let mut parts = vec![&self.steps];
        let mut next = self.place;
        while let Some(place) = next {
            let Place { from, steps } = &self.places[place];
            let size: usize = steps.iter().map(Step::size).sum();
            self.newer.budget.spend(size)?;
            parts.push(steps);
            next = *from;
        }
        let steps = parts.into_iter().rev().flatten();
        self.differences.push(steps.map(Step::text).collect());
        Ok(())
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
