//! Which annotation of each page is which in the other revision.

use std::collections::{HashMap, HashSet};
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
    let marks = marks((old, new), &|item| item.key.clone());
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
    let name = |side: &widgets::Side, item: &Annotation| {
        let field = item.id.and_then(|id| side.pairs.get(&id)?.first());
        match (field, item.pair) {
            (Some(field), _) => format!("field {field} {}", item.key),
            (None, Some(pair)) => format!("annotation {pair} {}", item.key),
            (None, None) => format!("object {:?} {}", item.id, item.key),
        }
    };
    Ok(Marks {
        older: mark(old, &|item| name(&widgets.old, item)),
        newer: mark(new, &|item| name(&widgets.new, item)),
    })
}

fn marks((old, new): (&Side, &Side), name: &impl Fn(&Annotation) -> String) -> Marks {
    Marks {
        older: mark(old, name),
        newer: mark(new, name),
    }
}

/// Makes the pages and annotations count, where others refer to them, by which they are.
fn mark(side: &Side, name: &impl Fn(&Annotation) -> String) -> HashMap<Id, Mark> {
    let mut marks = HashMap::new();
    // One that is on several pages counts as that of the first where it stays.
    for paired in [true, false] {
        for (items, number) in side.annotations.iter().zip(&side.numbers) {
            let items = items.iter().filter(|item| item.is_sound);
            for item in items.filter(|item| item.pair.is_some() == paired) {
                if let Some(id) = item.id {
                    let mark = || Mark::Annotation(format!("{number} {}", name(item)));
                    marks.entry(id).or_insert_with(mark);
                }
            }
        }
    }
    for (page, number) in side.pages.iter().zip(&side.numbers) {
        marks.insert(page.id, Mark::Always(format!("page {number}")));
    }
    marks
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
