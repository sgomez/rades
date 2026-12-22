//! Comparing two values where some objects count by what they are, not by what they hold.

use std::collections::HashMap;

use super::{Comparison, Rules};
use crate::pdf::object::{Id, Object};
use crate::pdf::{PdfError, Reader};

/// What stands for some objects of each PDF: a comparison does not go into them.
#[derive(Default, Clone)]
pub(crate) struct Marks {
    pub(crate) older: HashMap<Id, String>,
    pub(crate) newer: HashMap<Id, String>,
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
