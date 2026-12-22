//! Annotations that are not the widget of a field, page by page.

use std::collections::{HashMap, HashSet};

use super::State;
use super::change::Change;
use super::classify::Findings;
use super::form::{self, Node};
use crate::pdf::{self, Cursor, Id, Marks, Object, Page, PdfError, Reader, Spot};

/// An item of the `/Annots` of a page.
struct Annotation {
    id: Option<Id>,
    value: Object,
    /// What tells it from the others on its page when its object does not: its `/NM` or `/Rect`.
    key: String,
    /// Whether its `/Subtype` says it is a widget.
    widget: bool,
}

pub(super) fn find(
    before: &State<'_>,
    after: &State<'_>,
    tree: &[Node],
    paired: Option<Vec<Option<usize>>>,
    findings: &mut Findings,
) -> Result<(), PdfError> {
    let (older, newer) = (before.reader(), after.reader());
    // Without the pages of both, a change in them is unrecognized.
    let (Ok(old_pages), Ok(new_pages)) = (
        pdf::pages(&older, &before.pdf.catalog),
        pdf::pages(&newer, &after.pdf.catalog),
    ) else {
        return Ok(());
    };
    let pairs = paired.unwrap_or_else(|| pair_pages(&old_pages, &new_pages));
    let old_items = annotations(&older, &old_pages)?;
    let new_items = annotations(&newer, &new_pages)?;

    let mut marks = Marks::default();
    let mut numbers: Vec<_> = (0..old_pages.len()).map(|i| format!("gone {i}")).collect();
    for (new, old) in pairs.iter().enumerate() {
        if let Some(old) = old {
            numbers[*old] = new.to_string();
        }
    }
    mark(&mut marks.older, &old_pages, &old_items, &numbers);
    let numbers: Vec<_> = (0..new_pages.len()).map(|i| i.to_string()).collect();
    mark(&mut marks.newer, &new_pages, &new_items, &numbers);

    let (mut old_widgets, mut new_widgets) = (HashSet::new(), HashSet::new());
    gather(&form::read(before)?, &mut old_widgets);
    gather(tree, &mut new_widgets);
    for (number, (page, old)) in new_pages.iter().zip(pairs).enumerate() {
        let Some(old) = old else {
            continue;
        };
        let (old, new) = (&old_items[old], &new_items[number]);
        let kept = |items: &[Annotation]| {
            let ids = items.iter().filter_map(|item| item.id);
            let mut ids: Vec<_> = ids
                .filter(|id| old_widgets.contains(id) && new_widgets.contains(id))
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
        let same = |one: &Annotation, other: &Annotation| {
            pdf::same_values(&older, &newer, &one.value, &other.value, &marks)
        };
        changes(&old, &new, number + 1, &same, &mut findings.changes)?;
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
fn mark(
    marks: &mut HashMap<Id, String>,
    pages: &[Page],
    annotations: &[Vec<Annotation>],
    numbers: &[String],
) {
    for ((page, items), number) in pages.iter().zip(annotations).zip(numbers) {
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

/// One change for each annotation of a page that differs.
fn changes(
    old: &[&Annotation],
    new: &[&Annotation],
    page: usize,
    same: &impl Fn(&Annotation, &Annotation) -> Result<bool, PdfError>,
    found: &mut Vec<Change>,
) -> Result<(), PdfError> {
    let mut old_left = vec![true; old.len()];
    let mut new_left = vec![true; new.len()];
    // First those that did not change, so that none of them is taken for another that did.
    for (by_object, unchanged) in [(true, true), (false, true), (true, false), (false, false)] {
        let handle = |item: &Annotation| match (by_object, item.id) {
            (false, _) => Some((None, item.key.clone())),
            (true, Some(id)) => Some((Some(id), String::new())),
            (true, None) => None,
        };
        let mut candidates: HashMap<_, Vec<usize>> = HashMap::new();
        for (i, item) in old.iter().enumerate().rev() {
            if let Some(handle) = handle(item).filter(|_| old_left[i]) {
                candidates.entry(handle).or_default().push(i);
            }
        }
        for (i, item) in new.iter().enumerate() {
            let Some(handle) = handle(item).filter(|_| new_left[i]) else {
                continue;
            };
            let Some(candidates) = candidates.get_mut(&handle) else {
                continue;
            };
            let mut matched = None;
            for (at, other) in candidates.iter().enumerate().rev() {
                if !unchanged || same(old[*other], item)? {
                    matched = Some(at);
                    break;
                }
            }
            if let Some(at) = matched {
                old_left[candidates.remove(at)] = false;
                new_left[i] = false;
                if !unchanged {
                    found.push(Change::AnnotationModified { page });
                }
            }
        }
    }
    let count = |left: &[bool]| left.iter().filter(|left| **left).count();
    found.extend((0..count(&new_left)).map(|_| Change::AnnotationAdded { page }));
    found.extend((0..count(&old_left)).map(|_| Change::AnnotationRemoved { page }));
    Ok(())
}
