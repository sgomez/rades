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
    /// Of an annotation, only where one is meant: elsewhere it counts by what it holds.
    Annotation(String),
}

/// The entries that name an annotation, in others, in actions and in the structure tree.
const NAMES_ONE: [&[u8]; 7] = [
    b"AN",
    b"Annotation",
    b"Fields",
    b"IRT",
    b"Obj",
    b"Parent",
    b"Popup",
];

/// The marks of some objects of each PDF.
#[derive(Default, Clone)]
pub(crate) struct Marks {
    pub(crate) older: HashMap<Id, Mark>,
    pub(crate) newer: HashMap<Id, Mark>,
}

impl Marks {
    /// Those of two references that the last of these `steps` leads to, in an action that `hides` what
    /// its `/T` names or in something else.
    pub(super) fn of(&self, (one, other): Pair, steps: &[Step], hides: bool) -> [Option<&Mark>; 2] {
        // The steps start at the object, so one in an array of its own does not count.
        let key = steps.iter().rev().find_map(|step| match step {
            Step::Key(key) => Some(key.as_slice()),
            Step::Index(_) => None,
        });
        let meant = key.is_some_and(|key| NAMES_ONE.contains(&key) || hides && key == b"T");
        let counts = |mark: &&Mark| meant || matches!(mark, Mark::Always(_));
        let one = one.and_then(|one| self.older.get(&one));
        [one, self.newer.get(&other)].map(|mark| mark.filter(counts))
    }
}

impl<P> Comparison<'_, '_, P> {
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
