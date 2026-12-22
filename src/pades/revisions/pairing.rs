//! Which annotation of each page is which in the other revision.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::hash::Hash;

use super::annotations::{Annotation, Side};
use super::widgets::{self, Widgets};
use crate::pdf::{self, Id, Mark, Marks, PdfError, Reader};

/// Pairs the annotations of each page with those of the older one that it is, if it is any, and
/// gives what stands for each where others refer to it.
pub(super) fn pair(
    (older, newer): (&Reader<'_>, &Reader<'_>),
    pages: &[Option<usize>],
    (old, new): (&mut Side, &mut Side),
    widgets: &Widgets,
) -> Result<Marks, PdfError> {
    // Until they are paired, two of a page with the same key stand for the same.
    let marks = marks((old, new), widgets, false);
    let mut count = 0;
    for (number, page) in pages.iter().enumerate() {
        let Some(page) = *page else {
            continue;
        };
        let (ones, items) = (&old.annotations[page], &new.annotations[number]);
        let left = (
            others(ones, (&widgets.old, &widgets.new), items),
            others(items, (&widgets.new, &widgets.old), ones),
        );
        let same = |one: &usize, other: &usize| {
            let (one, other) = (&ones[*one], &items[*other]);
            let apart = one.apart.iter().chain(&other.apart).map(|(_, key)| *key);
            let except: Vec<_> = apart
                .filter(|key| !one.plain.contains(key) && !other.plain.contains(key))
                .collect();
            pdf::same_values(older, newer, (&one.value, &other.value), &except, &marks)
        };
        let handle = |item: &Annotation, by_object| match (by_object, item.id) {
            (false, _) => Some((None, item.key.clone())),
            (true, Some(id)) => Some((Some(id), String::new())),
            (true, None) => None,
        };
        let handles = (
            |at: &usize, by_object| handle(&ones[*at], by_object),
            |at: &usize, by_object| handle(&items[*at], by_object),
        );
        let matched = matched((&left.0, &left.1), &handles, same)?;
        for (one, other) in matched.pairs {
            old.annotations[page][left.0[one]].pair = Some(count);
            new.annotations[number][left.1[other]].pair = Some(count);
            count += 1;
        }
        for at in matched.removed {
            old.annotations[page][left.0[at]].is_alone = true;
        }
        for at in matched.added {
            new.annotations[number][left.1[at]].is_alone = true;
        }
    }
    Ok(self::marks((old, new), widgets, true))
}

fn marks((old, new): (&Side, &Side), widgets: &Widgets, are_paired: bool) -> Marks {
    Marks {
        older: mark(old, (&widgets.old, &widgets.new), are_paired),
        newer: mark(new, (&widgets.new, &widgets.old), are_paired),
    }
}

/// Makes the pages, fields and annotations count, where others refer to them, by which they are:
/// the annotations by their pairs or, until they are paired, by their keys.
fn mark(
    side: &Side,
    (own, other): (&widgets::Side, &widgets::Side),
    are_paired: bool,
) -> HashMap<Id, Mark> {
    let mut marks = of_fields(own);
    let mut pairs: HashMap<Id, BTreeSet<usize>> = HashMap::new();
    for (at, items) in side.annotations.iter().enumerate() {
        for item in items.iter().filter(|item| item.is_sound) {
            let Some(id) = item.id.filter(|id| !own.has(*id)) else {
                continue;
            };
            if !are_paired {
                let name = || Mark::Named(vec![format!("{} {}", side.numbers[at], item.key)]);
                marks.entry(id).or_insert_with(name);
                continue;
            }
            pairs.entry(id).or_default().extend(item.pair);
            // One given to a field, or by it, is the same as the field.
            let is_given = side.paired[at] && !item.is_alone && given(item, own, other);
            let alone = if is_given { FIELD } else { "annotation" };
            marks.entry(id).or_insert(Mark::Alone(alone));
        }
    }
    // One of several pages is the same only if it is on all of them.
    for (id, pairs) in pairs.into_iter().filter(|(_, pairs)| !pairs.is_empty()) {
        marks.insert(id, Mark::Named(vec![format!("annotations {pairs:?}")]));
    }
    for (page, number) in side.pages.iter().zip(&side.numbers) {
        marks.insert(page.id, Mark::Always(format!("page {number}")));
    }
    marks
}

const FIELD: &str = "field";

/// Those of the fields and their widgets, where one object may be both.
fn of_fields(side: &widgets::Side) -> HashMap<Id, Mark> {
    let ids = side.fields.keys().chain(&side.all);
    let mark = |id: &Id| {
        let field = side.fields.get(id).copied().flatten();
        let field = field.map(|pair| format!("field {pair}"));
        let widgets = side.pairs.get(id).map(|pairs| format!("widgets {pairs:?}"));
        let names: Vec<_> = field.into_iter().chain(widgets).collect();
        if names.is_empty() {
            Mark::Alone(FIELD)
        } else {
            Mark::Named(names)
        }
    };
    ids.map(|id| (*id, mark(id))).collect()
}

/// Whether the object of an annotation of no field is, in the other revision, of a field that this
/// one does not have: a new field may take it, and a removed one leave it.
pub(super) fn given(item: &Annotation, own: &widgets::Side, other: &widgets::Side) -> bool {
    let given = |id| !own.all.contains(&id) && other.is_alone(id);
    item.widget && item.id.is_some_and(given)
}

/// The indices of the items that are not widgets of a field of their `own` form nor were `given`
/// where they are.
fn others(
    items: &[Annotation],
    (own, other): (&widgets::Side, &widgets::Side),
    there: &[Annotation],
) -> Vec<usize> {
    let there: HashSet<Id> = there.iter().filter_map(|item| item.id).collect();
    let of_field = |item: &Annotation| {
        item.id.is_some_and(|id| own.all.contains(&id))
            || item.id.is_some_and(|id| there.contains(&id)) && given(item, own, other)
    };
    let all = 0..items.len();
    all.filter(|at| !of_field(&items[*at])).collect()
}

/// How two lists of things differ, by their indices.
#[derive(Default)]
pub(super) struct Matched {
    /// In the older and in the newer list, whether they changed or not.
    pub(super) pairs: Vec<(usize, usize)>,
    /// In the newer list.
    pub(super) modified: Vec<usize>,
    /// In the newer list.
    pub(super) added: Vec<usize>,
    /// In the older list.
    pub(super) removed: Vec<usize>,
}

/// Pairs the `old` and `new` things, by their object and then by their key: the handles of each
/// list give the one asked for.
pub(super) fn matched<T, H: Eq + Hash>(
    (old, new): (&[T], &[T]),
    handles: &(
        impl Fn(&T, bool) -> Option<H>,
        impl Fn(&T, bool) -> Option<H>,
    ),
    same: impl Fn(&T, &T) -> Result<bool, PdfError>,
) -> Result<Matched, PdfError> {
    let mut found = Matched::default();
    let mut old_left = vec![true; old.len()];
    let mut new_left = vec![true; new.len()];
    // First those that did not change, so that none of them is taken for another that did.
    for (by_object, unchanged) in [(true, true), (false, true), (true, false), (false, false)] {
        let mut candidates: HashMap<_, Vec<usize>> = HashMap::new();
        for (i, item) in old.iter().enumerate().rev() {
            if let Some(handle) = (handles.0)(item, by_object).filter(|_| old_left[i]) {
                candidates.entry(handle).or_default().push(i);
            }
        }
        for (i, item) in new.iter().enumerate() {
            let Some(handle) = (handles.1)(item, by_object).filter(|_| new_left[i]) else {
                continue;
            };
            let Some(candidates) = candidates.get_mut(&handle) else {
                continue;
            };
            let mut matched = None;
            for (at, other) in candidates.iter().enumerate().rev() {
                if !unchanged || same(&old[*other], item)? {
                    matched = Some(at);
                    break;
                }
            }
            if let Some(at) = matched {
                let other = candidates.remove(at);
                old_left[other] = false;
                new_left[i] = false;
                found.pairs.push((other, i));
                if !unchanged {
                    found.modified.push(i);
                }
            }
        }
    }
    let left = |left: &[bool]| (0..left.len()).filter(|i| left[*i]).collect();
    found.added = left(&new_left);
    found.removed = left(&old_left);
    Ok(found)
}
