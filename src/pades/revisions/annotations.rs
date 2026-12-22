//! Annotations that are not the widget of a field, page by page.

use std::collections::{BTreeSet, HashMap, HashSet};

use super::State;
use super::active::{self, What};
use super::change::Change;
use super::classify::Findings;
use super::explain::Touched;
use super::form::Node;
use super::pairing::{given, pair};
use super::widgets::Widgets;
use crate::pdf::{self, Cursor, Id, Marks, Object, Page, PdfError, Reader};

/// An item of the `/Annots` of a page.
pub(super) struct Annotation {
    pub(super) id: Option<Id>,
    pub(super) value: Object,
    /// What it is known by when its object does not tell: its `/NM` or `/Rect`, which others of its
    /// page may have too.
    pub(super) key: String,
    /// Whether its `/Subtype` says it is a widget.
    pub(super) widget: bool,
    /// Whether it is a dictionary with a `/Subtype` and no stream, as an annotation has to be.
    pub(super) is_sound: bool,
    /// Its entries that are compared apart.
    pub(super) apart: Vec<(What, &'static str)>,
    /// Those that would be if they held something else.
    pub(super) plain: Vec<&'static str>,
    /// The number of the pair it is in, if it is the same as one of the other revision.
    pub(super) pair: Option<usize>,
    /// Whether its page is in both revisions and it is not: it was added or removed.
    pub(super) is_alone: bool,
}

/// What makes an annotation the widget of a field, or the field itself.
const OF_FIELD: [&str; 16] = [
    "DA", "DV", "FT", "Ff", "Lock", "MaxLen", "Opt", "Parent", "Q", "RV", "SV", "T", "TI", "TM",
    "TU", "V",
];

/// The pages of both revisions and what is on them.
pub(super) struct Pages {
    /// The older page of each newer one.
    pairs: Vec<Option<usize>>,
    pub(super) old: Side,
    pub(super) new: Side,
    pub(super) marks: Marks,
    widgets: Widgets,
    /// The older pages that stay and have each annotation, of the older revision and of the newer
    /// one, where those of a page added are after the others.
    shown: (HashMap<Id, BTreeSet<usize>>, HashMap<Id, BTreeSet<usize>>),
}

pub(super) struct Side {
    /// Which revision it is.
    pub(super) name: &'static str,
    pub(super) pages: Vec<Page>,
    pub(super) annotations: Vec<Vec<Annotation>>,
    /// Of each page, the number it has in the newer revision, or that it is gone.
    pub(super) numbers: Vec<String>,
    /// Whether each page is in the other revision.
    pub(super) paired: Vec<bool>,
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
    trees: (&[Node], &[Node]),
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
    let kept: BTreeSet<usize> = pairs.iter().flatten().copied().collect();
    let mut old = Side {
        name: "older",
        annotations: annotations(&older, &old_pages)?,
        paired: (0..old_pages.len()).map(|i| kept.contains(&i)).collect(),
        pages: old_pages,
        numbers,
    };
    let mut new = Side {
        name: "newer",
        paired: pairs.iter().map(Option::is_some).collect(),
        annotations: annotations(&newer, &new_pages)?,
        numbers: (0..new_pages.len()).map(|i| i.to_string()).collect(),
        pages: new_pages,
    };
    let widgets = Widgets::read(&older, &newer, trees)?;
    let marks = pair((&older, &newer), &pairs, (&mut old, &mut new), &widgets)?;
    let mut shown = (HashMap::new(), HashMap::new());
    for (number, items) in old.annotations.iter().enumerate() {
        if old.paired[number] {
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
        widgets,
        shown,
    }))
}

fn show(shown: &mut HashMap<Id, BTreeSet<usize>>, items: &[Annotation], page: usize) {
    for id in items.iter().filter_map(|item| item.id) {
        shown.entry(id).or_default().insert(page);
    }
}

/// Compares the annotations of each page, but for their entries that are told as another change.
pub(super) fn find(
    before: &State<'_>,
    after: &State<'_>,
    pages: &Pages,
    touched: &Touched,
    findings: &mut Findings,
) -> Result<(), PdfError> {
    let (older, newer) = (before.reader(), after.reader());
    let widgets = &pages.widgets;
    let told: Vec<What> = What::ALL
        .into_iter()
        .filter(|what| what.is_in(&findings.changes))
        .collect();
    for (number, (page, old)) in pages.new.pages.iter().zip(&pages.pairs).enumerate() {
        let Some(old) = *old else {
            continue;
        };
        let (old, new) = (&pages.old.annotations[old], &pages.new.annotations[number]);
        let moved = moved(&newer, widgets, (old, new), touched, findings)?;
        let object = Cursor::object(&newer, page.id)?;
        if moved.is_empty() {
            findings.rules.explain(object.entry("Annots"));
        } else {
            // It is left for the comparison to report.
            let array = object.child(&newer, "Annots")?;
            let spot = array.map_or_else(|| object.entry("Annots"), |array| array.spot().clone());
            findings.moved.entry(spot).or_default().extend(moved);
        }

        let same = |one: &Annotation, other: &Annotation, except: &[&'static str]| {
            let both = |entry| one.apart.contains(entry) && other.apart.contains(entry);
            let apart = one.apart.iter().chain(&other.apart);
            let apart = apart.filter(|entry| both(entry) || told.contains(&entry.0));
            let except: Vec<_> = apart
                .map(|(_, key)| *key)
                .chain(except.iter().copied())
                .collect();
            let values = (&one.value, &other.value);
            pdf::same_values(&older, &newer, values, &except, &pages.marks)
        };
        let mut modified = 0;
        let new_by_id = by_id(new);
        for one in old {
            let other = one.id.and_then(|id| new_by_id.get(&id));
            if let Some(other) = other.filter(|_| given(one, &widgets.old, &widgets.new)) {
                modified += usize::from(!same(one, other, &OF_FIELD)?);
            }
        }
        let pairs = old.iter().filter_map(|one| Some((one.pair?, one)));
        let pairs: HashMap<_, _> = pairs.collect();
        for other in new {
            if let Some(one) = other.pair.and_then(|pair| pairs.get(&pair)) {
                modified += usize::from(!same(one, other, &[])?);
            }
        }
        let alone = |items: &[Annotation]| items.iter().filter(|item| item.is_alone).count();
        let page = number + 1;
        let changes = &mut findings.changes;
        changes.extend((0..modified).map(|_| Change::AnnotationModified { page }));
        changes.extend((0..alone(new)).map(|_| Change::AnnotationAdded { page }));
        changes.extend((0..alone(old)).map(|_| Change::AnnotationRemoved { page }));
    }
    Ok(())
}

/// The fields with a widget that left or joined a page, but for those that signing put there.
fn moved(
    reader: &Reader<'_>,
    widgets: &Widgets,
    (old, new): (&[Annotation], &[Annotation]),
    touched: &Touched,
    findings: &Findings,
) -> Result<BTreeSet<String>, PdfError> {
    let mut times: HashMap<usize, isize> = HashMap::new();
    for (items, side, step) in [(old, &widgets.old, -1), (new, &widgets.new, 1)] {
        for id in items.iter().filter_map(|item| item.id) {
            let pairs = side.pairs.get(&id).map_or(&[][..], Vec::as_slice);
            reader.budget.spend(size_of_val(pairs))?;
            for pair in pairs {
                *times.entry(*pair).or_default() += step;
            }
        }
    }
    let settled = &findings.settled;
    let moved = times.into_iter().filter_map(|(pair, times)| {
        let pair = &widgets.pairs[pair];
        let judged = settled.0.contains(&pair.ids.0) || settled.1.contains(&pair.ids.1);
        let placed = times > 0 && touched.signed.contains(&pair.holder);
        (times != 0 && !judged && !placed).then(|| pair.field.clone())
    });
    Ok(moved.collect())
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
            let (object, is_stream) = reader.follow_any(value)?;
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
            let (subtype, apart) = match &*object {
                Object::Dict(dict) => (
                    reader.lookup(dict, "Subtype")?,
                    active::apart(reader, dict)?,
                ),
                _ => (None, Vec::new()),
            };
            let plain = match &*object {
                Object::Dict(dict) => active::plain(dict, &apart),
                _ => Vec::new(),
            };
            annotations.push(Annotation {
                id,
                value: value.clone(),
                key,
                widget: subtype.as_deref() == Some(&Object::name("Widget")),
                is_sound: subtype.is_some() && !is_stream,
                apart,
                plain,
                pair: None,
                is_alone: false,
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

fn by_id(items: &[Annotation]) -> HashMap<Id, &Annotation> {
    let with_id = items.iter().filter_map(|item| Some((item.id?, item)));
    with_id.collect()
}
