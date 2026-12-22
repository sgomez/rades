//! Annotations that are not the widget of a field, page by page.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::hash::Hash;

use super::State;
use super::change::Change;
use super::classify::Findings;
use super::form::Node;
use crate::pdf::{self, Cursor, Id, Marks, Object, Page, PdfError, Reader, Spot};

/// An item of the `/Annots` of a page.
pub(super) struct Annotation {
    pub(super) id: Option<Id>,
    pub(super) value: Object,
    /// What tells it from the others on its page when its object does not: its `/NM` or `/Rect`.
    pub(super) key: String,
    /// Whether its `/Subtype` says it is a widget.
    widget: bool,
}

/// The pages of both revisions and what is on them.
pub(super) struct Pages {
    /// The older page of each newer one.
    pairs: Vec<Option<usize>>,
    pub(super) old: Side,
    pub(super) new: Side,
    pub(super) marks: Marks,
    /// The older pages that stay and have each annotation, of the older revision and of the newer
    /// one, where those of a page added are after the others.
    shown: (HashMap<Id, BTreeSet<usize>>, HashMap<Id, BTreeSet<usize>>),
}

pub(super) struct Side {
    pub(super) pages: Vec<Page>,
    pub(super) annotations: Vec<Vec<Annotation>>,
    /// Of each page, the number it has in the newer revision, or that it is gone.
    pub(super) numbers: Vec<String>,
}

impl Pages {
    /// Whether the same pages have the older annotation `one` and the newer `other`.
    pub(super) fn both_show(&self, one: Id, other: Id) -> bool {
        self.shown.0.get(&one) == self.shown.1.get(&other)
    }
}

/// `None` without the pages of both, when a change in them is unrecognized.
pub(super) fn read(
    before: &State<'_>,
    after: &State<'_>,
    paired: Option<Vec<Option<usize>>>,
) -> Result<Option<Pages>, PdfError> {
    let (older, newer) = (before.reader(), after.reader());
    let (Ok(old_pages), Ok(new_pages)) = (
        pdf::pages(&older, &before.pdf.catalog),
        pdf::pages(&newer, &after.pdf.catalog),
    ) else {
        return Ok(None);
    };
    let pairs = paired.unwrap_or_else(|| pair_pages(&old_pages, &new_pages));
    let mut numbers: Vec<_> = (0..old_pages.len()).map(|i| format!("gone {i}")).collect();
    for (new, old) in pairs.iter().enumerate() {
        if let Some(old) = old {
            numbers[*old] = new.to_string();
        }
    }
    let old = Side {
        annotations: annotations(&older, &old_pages)?,
        pages: old_pages,
        numbers,
    };
    let new = Side {
        annotations: annotations(&newer, &new_pages)?,
        numbers: (0..new_pages.len()).map(|i| i.to_string()).collect(),
        pages: new_pages,
    };
    let mut marks = Marks::default();
    mark(&mut marks.older, &old);
    mark(&mut marks.newer, &new);
    let mut shown = (HashMap::new(), HashMap::new());
    let kept: BTreeSet<usize> = pairs.iter().flatten().copied().collect();
    for (number, items) in old.annotations.iter().enumerate() {
        if kept.contains(&number) {
            show(&mut shown.0, items, number);
        }
    }
    for (number, (items, paired)) in new.annotations.iter().zip(&pairs).enumerate() {
        show(
            &mut shown.1,
            items,
            paired.unwrap_or(old.pages.len() + number),
        );
    }
    Ok(Some(Pages {
        pairs,
        old,
        new,
        marks,
        shown,
    }))
}

fn show(shown: &mut HashMap<Id, BTreeSet<usize>>, items: &[Annotation], page: usize) {
    for id in items.iter().filter_map(|item| item.id) {
        shown.entry(id).or_default().insert(page);
    }
}

/// Compares the annotations of each page, but for the entries that `apart` says are another change.
pub(super) fn find(
    before: &State<'_>,
    after: &State<'_>,
    (earlier_tree, tree): (&[Node], &[Node]),
    pages: &Pages,
    apart: &[&str],
    findings: &mut Findings,
) -> Result<(), PdfError> {
    let (older, newer) = (before.reader(), after.reader());
    let (mut old_widgets, mut new_widgets) = (HashSet::new(), HashSet::new());
    gather(earlier_tree, &mut old_widgets);
    gather(tree, &mut new_widgets);
    for (number, (page, old)) in pages.new.pages.iter().zip(&pages.pairs).enumerate() {
        let Some(old) = *old else {
            continue;
        };
        let (old, new) = (&pages.old.annotations[old], &pages.new.annotations[number]);
        let kept = |items: &[Annotation]| {
            let ids = items.iter().filter_map(|item| item.id);
            let mut ids: Vec<_> = ids
                .filter(|id| old_widgets.contains(id) && new_widgets.contains(id))
                .filter(|id| !findings.settled.contains(id))
                .collect();
            ids.sort_unstable();
            ids
        };
        // A widget that leaves or joins a page is left for the comparison to report.
        if kept(old) == kept(new) {
            findings.rules.explain(Spot::entry(page.id, "Annots"));
        }
        let old = others(old, &old_widgets, &new_widgets);
        let new = others(new, &new_widgets, &old_widgets);
        let same = |one: &&Annotation, other: &&Annotation| {
            let values = (&one.value, &other.value);
            pdf::same_values(&older, &newer, values, apart, &pages.marks)
        };
        let handle = |item: &&Annotation, by_object| match (by_object, item.id) {
            (false, _) => Some((None, item.key.clone())),
            (true, Some(id)) => Some((Some(id), String::new())),
            (true, None) => None,
        };
        let matched = matched(&old, &new, handle, same)?;
        let page = number + 1;
        let changes = &mut findings.changes;
        changes.extend((0..matched.modified).map(|_| Change::AnnotationModified { page }));
        changes.extend((0..matched.added).map(|_| Change::AnnotationAdded { page }));
        changes.extend((0..matched.removed).map(|_| Change::AnnotationRemoved { page }));
    }
    Ok(())
}

/// The older page of each newer one, when a page tree has a fault: that of its object or, failing that, of its number.
fn pair_pages(old: &[Page], new: &[Page]) -> Vec<Option<usize>> {
    let by_id: HashMap<Id, usize> = old.iter().enumerate().map(|(i, p)| (p.id, i)).collect();
    let kept: HashSet<Id> = new.iter().map(|page| page.id).collect();
    let pair = |(number, page): (usize, &Page)| {
        let same_number = || {
            let other = old.get(number)?;
            (!kept.contains(&other.id)).then_some(number)
        };
        by_id.get(&page.id).copied().or_else(same_number)
    };
    new.iter().enumerate().map(pair).collect()
}

/// The annotations of each page.
fn annotations(reader: &Reader<'_>, pages: &[Page]) -> Result<Vec<Vec<Annotation>>, PdfError> {
    let of_page = |page: &Page| {
        let array = Cursor::object(reader, page.id)?.child(reader, "Annots")?;
        let items = match array.as_ref().map(Cursor::value) {
            Some(Object::Array(items)) => items.as_slice(),
            _ => &[],
        };
        let mut annotations = Vec::new();
        for value in items {
            let object = reader.follow(value)?;
            if *object == Object::Null {
                continue;
            }
            reader.budget.spend(value.size())?;
            let id = match value {
                Object::Ref(id) => Some(*id),
                _ => None,
            };
            let key = key(reader, &object)?;
            reader.budget.spend(key.len())?;
            let widget = match &*object {
                Object::Dict(dict) => reader
                    .lookup(dict, "Subtype")?
                    .is_some_and(|subtype| *subtype == Object::name("Widget")),
                _ => false,
            };
            annotations.push(Annotation {
                id,
                value: value.clone(),
                key,
                widget,
            });
        }
        Ok(annotations)
    };
    pages.iter().map(of_page).collect()
}

fn key(reader: &Reader<'_>, annotation: &Object) -> Result<String, PdfError> {
    let Object::Dict(dict) = annotation else {
        return Ok(String::new());
    };
    let subtype = reader.lookup(dict, "Subtype")?;
    if let Some(name) = reader.lookup(dict, "NM")? {
        return Ok(format!("{subtype:?} {name:?}"));
    }
    // A damaged one is told apart by its object alone.
    let rect = pdf::bounds(reader, dict, "Rect", "/Rect").ok().flatten();
    Ok(format!("{subtype:?} {rect:?}"))
}

/// Makes the pages and annotations count, where others refer to them, by which they are.
fn mark(marks: &mut HashMap<Id, String>, side: &Side) {
    let pages = side.pages.iter().zip(&side.annotations);
    for ((page, items), number) in pages.zip(&side.numbers) {
        for item in items {
            if let Some(id) = item.id {
                marks.insert(id, format!("annotation {number} {}", item.key));
            }
        }
        marks.insert(page.id, format!("page {number}"));
    }
}

fn gather(nodes: &[Node], widgets: &mut HashSet<Id>) {
    for node in nodes {
        widgets.extend(&node.widgets);
        gather(&node.kids, widgets);
    }
}

/// The items that are not widgets of a field of their `own` form, nor widgets that the `other` one
/// has: an annotation may give its object to a new field, and a removed field leave its widget.
fn others<'a>(
    items: &'a [Annotation],
    own: &HashSet<Id>,
    other: &HashSet<Id>,
) -> Vec<&'a Annotation> {
    let of_field = |item: &Annotation| {
        item.id
            .is_some_and(|id| own.contains(&id) || item.widget && other.contains(&id))
    };
    items.iter().filter(|item| !of_field(item)).collect()
}

/// How two lists of things differ.
#[derive(Default)]
pub(super) struct Matched {
    pub(super) modified: usize,
    pub(super) added: usize,
    pub(super) removed: usize,
}

/// Pairs the `old` and `new` things, by their object and then by their key: `handle` gives the one
/// asked for.
pub(super) fn matched<T, H: Eq + Hash>(
    old: &[T],
    new: &[T],
    handle: impl Fn(&T, bool) -> Option<H>,
    same: impl Fn(&T, &T) -> Result<bool, PdfError>,
) -> Result<Matched, PdfError> {
    let mut found = Matched::default();
    let mut old_left = vec![true; old.len()];
    let mut new_left = vec![true; new.len()];
    // First those that did not change, so that none of them is taken for another that did.
    for (by_object, unchanged) in [(true, true), (false, true), (true, false), (false, false)] {
        let mut candidates: HashMap<_, Vec<usize>> = HashMap::new();
        for (i, item) in old.iter().enumerate().rev() {
            if let Some(handle) = handle(item, by_object).filter(|_| old_left[i]) {
                candidates.entry(handle).or_default().push(i);
            }
        }
        for (i, item) in new.iter().enumerate() {
            let Some(handle) = handle(item, by_object).filter(|_| new_left[i]) else {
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
                old_left[candidates.remove(at)] = false;
                new_left[i] = false;
                found.modified += usize::from(!unchanged);
            }
        }
    }
    let count = |left: &[bool]| left.iter().filter(|left| **left).count();
    found.added = count(&new_left);
    found.removed = count(&old_left);
    Ok(found)
}
