//! Comparing two values where some objects count by what they are, not by what they hold.

use std::collections::HashMap;

use super::{Comparison, Pair, Rules};
use crate::pdf::object::{Dict, Id, Object};
use crate::pdf::spot::Step;
use crate::pdf::{PdfError, Reader};

/// What stands for an object: a comparison does not go into it.
#[derive(Clone, PartialEq, Eq)]
pub(crate) enum Mark {
    Always(String),
    /// Of an annotation or a field, only where one is meant: elsewhere it counts by what it holds.
    /// Two with a name in common are the same.
    Named(Vec<String>),
    /// As a named one, but the other PDF does not have it. What it is tells whether the same object
    /// is something else there.
    Alone(&'static str),
}

/// The entries that name an annotation or a field, in others, in actions and in the structure tree.
const NAMES_ONE: [&[u8]; 8] = [
    b"AN",
    b"Annotation",
    b"Fields",
    b"IRT",
    b"Obj",
    b"Parent",
    b"Popup",
    b"TA",
];

/// The marks of some objects of each PDF.
#[derive(Default, Clone)]
pub(crate) struct Marks {
    pub(crate) older: HashMap<Id, Mark>,
    pub(crate) newer: HashMap<Id, Mark>,
}

impl Marks {
    /// Those of two references, where an annotation or a field is `meant` or not.
    fn of(&self, (one, other): Pair, meant: bool) -> [Option<&Mark>; 2] {
        let counts = |mark: &&Mark| meant || matches!(mark, Mark::Always(_));
        let one = one.and_then(|one| self.older.get(&one));
        [one, self.newer.get(&other)].map(|mark| mark.filter(counts))
    }
}

impl<P> Comparison<'_, '_, P> {
    /// Whether two references stand for the same, or `None` if what they lead to tells it.
    pub(super) fn marked(&self, one: Id, other: Id) -> Result<Option<bool>, PdfError> {
        let Some(marks) = self.marks else {
            return Ok(None);
        };
        let same = match marks.of((Some(one), other), self.names_one()) {
            [None, None] => return Ok(None),
            [Some(Mark::Always(a)), Some(Mark::Always(b))] => a == b,
            [Some(Mark::Named(a)), Some(Mark::Named(b))] => a.iter().any(|name| b.contains(name)),
            [Some(Mark::Alone(a)), Some(Mark::Alone(b))] => one == other && a == b,
            // It was added or removed, which is no change to what names it.
            [Some(Mark::Alone(_)), None] => one == other && is_unused(self.newer, other)?,
            [None, Some(Mark::Alone(_))] => one == other && is_unused(self.older, one)?,
            _ => false,
        };
        Ok(Some(same))
    }

    /// Whether the values being compared name an annotation or a field, by the last key that leads to
    /// them, which may be in the object that refers to their array.
    pub(super) fn names_one(&self) -> bool {
        let key = self.at.steps.iter().rev().find_map(|step| match step {
            Step::Key(key) => Some(key.as_slice()),
            Step::Index(_) => None,
        });
        key.map_or(self.at.names, |key| {
            NAMES_ONE.contains(&key) || self.hides && key == b"T"
        })
    }

    /// Whether both are actions that hide annotations: in others, `/T` is something else.
    pub(super) fn is_hide(&self, one: &Dict, other: &Dict) -> Result<bool, PdfError> {
        let is_hide = |reader: &Reader<'_>, dict: &Dict| {
            let kind = reader.lookup(dict, "S")?;
            Ok::<_, PdfError>(kind.as_deref() == Some(&Object::name("Hide")))
        };
        let has_target = one.entries().any(|(key, _)| key == b"T");
        Ok(has_target && is_hide(self.older, one)? && is_hide(self.newer, other)?)
    }
}

/// Whether an object with no mark is nothing, or an annotation that is on no page.
fn is_unused(reader: &Reader<'_>, id: Id) -> Result<bool, PdfError> {
    let object = Object::Ref(id);
    let (object, is_stream) = reader.follow_any(&object)?;
    Ok(match &*object {
        Object::Null => true,
        Object::Dict(dict) => !is_stream && reader.lookup(dict, "Subtype")?.is_some(),
        _ => false,
    })
}

/// Whether `one` and `other` say the same. The marks of the two values themselves do not count,
/// nor the entries `except` if both are dictionaries.
pub(crate) fn same_values(
    older: &Reader<'_>,
    newer: &Reader<'_>,
    (one, other): (&Object, &Object),
    except: &[&str],
    marks: &Marks,
) -> Result<bool, PdfError> {
    newer.budget.spend(size_of::<Comparison<'_, '_, ()>>())?;
    let rules = Rules::<()>::default();
    let mut comparison = Comparison::new(older, newer, &rules);
    comparison.marks = Some(marks);
    if let Object::Ref(id) = other {
        comparison.at.holder = (Some(*id), 0);
    }
    let (one, other) = (older.find(one)?, newer.find(other)?);
    newer
        .budget
        .spend(one.object.size() + other.object.size())?;
    match (&*one.object, &*other.object) {
        (Object::Dict(a), Object::Dict(b)) if one.data.is_none() && other.data.is_none() => {
            comparison.dicts(a, b, except)?;
        }
        _ => comparison.found(&one, &other)?,
    }
    comparison.drain()?;
    Ok(comparison.differences.is_empty())
}
