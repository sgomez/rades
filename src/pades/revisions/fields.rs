//! Form fields that a revision fills in, redraws or adds.

use std::collections::{HashMap, HashSet, VecDeque};

use super::State;
use super::change::Change;
use super::classify::{Findings, Part};
use super::explain::Touched;
use super::form::{self, Entry, Field, Node};
use crate::pdf::{self, Object, PdfError, Reader, Spot};

const VALUE: [Entry; 3] = [Entry::Value, Entry::RichValue, Entry::Selected];
const DRAWING: [Entry; 2] = [Entry::Style, Entry::Alignment];

/// How a widget looks; what moves or hides it is not here.
const OF_WIDGET: [&str; 7] = ["AP", "AS", "BS", "Border", "DA", "MK", "Q"];

pub(super) fn find(
    before: &State<'_>,
    after: &State<'_>,
    tree: &[Node],
    touched: &mut Touched,
    findings: &mut Findings,
) -> Result<(), PdfError> {
    let (older, newer) = (before.reader(), after.reader());
    let earlier_tree = form::read(before)?;
    let mut earlier: HashMap<String, VecDeque<Field<'_>>> = HashMap::new();
    for field in form::terminals(&older, &earlier_tree)? {
        earlier
            .entry(field.name.clone())
            .or_default()
            .push_back(field);
    }
    let fields = form::terminals(&newer, tree)?;
    // What a signature field may inherit is never explained by another field.
    let signatures = fields.iter().filter(|field| is_signature(field));
    let above = signatures.filter_map(|field| Some(field.path.split_last()?.1));
    let kept: HashSet<_> = above.flatten().copied().collect();

    for field in &fields {
        let name = field.name.clone();
        let Some(earlier) = earlier.get_mut(&name).and_then(VecDeque::pop_front) else {
            if !before.form.names.contains(&name) && !is_signature(field) {
                findings.changes.push(Change::FieldAdded { field: name });
                touched.new.insert(field.node.id);
            }
            continue;
        };
        let signed = |field: &Field<'_>| is_signature(field) && field.value(Entry::Value).is_some();
        if is_signature(&earlier) != is_signature(field) || signed(&earlier) || signed(field) {
            continue;
        }
        let differ = |entries: &[Entry]| differ((&older, &earlier), (&newer, field), entries);
        // The value of a signature field is a signature.
        let value = if is_signature(field) { &[][..] } else { &VALUE };
        // Whoever has an entry, it is judged by the fields that it reaches.
        for &entry in value.iter().chain(&DRAWING) {
            let holders = [earlier.holder(entry), field.holder(entry)];
            let holders = holders.into_iter().flatten();
            for id in holders.filter_map(|holder| field.path.get(holder)) {
                if !kept.contains(id) {
                    findings.rules.explain(Spot::entry(*id, entry.key()));
                }
            }
        }
        if differ(value)? {
            findings.changes.push(Change::FieldFilled { field: name });
        } else if differ(&DRAWING)? {
            let change = Change::FieldAppearanceChanged { field: name };
            findings.changes.push(change);
        } else {
            set_widgets_apart(field, findings);
            continue;
        }
        for widget in &field.node.widgets {
            for key in OF_WIDGET.into_iter().chain(["M"]) {
                findings.rules.explain(Spot::entry(*widget, key));
            }
        }
    }
    Ok(())
}

fn is_signature(field: &Field<'_>) -> bool {
    matches!(field.value(Entry::Type), Some(Object::Name(kind)) if kind == b"Sig")
}

fn differ(
    (older, earlier): (&Reader<'_>, &Field<'_>),
    (newer, field): (&Reader<'_>, &Field<'_>),
    entries: &[Entry],
) -> Result<bool, PdfError> {
    for &entry in entries {
        if pdf::differ((older, earlier.value(entry)), (newer, field.value(entry)))? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn set_widgets_apart(field: &Field<'_>, findings: &mut Findings) {
    let index = findings.unfilled.len();
    findings.unfilled.push(field.name.clone());
    for widget in &field.node.widgets {
        // Those of the field itself are compared with the ones it inherits.
        let inherited = |key: &&str| DRAWING.iter().any(|entry| entry.key() == *key);
        let own = *widget == field.node.id;
        for key in OF_WIDGET.into_iter().filter(|key| !(own && inherited(key))) {
            let spot = Spot::entry(*widget, key);
            findings.rules.set_apart(spot, Part::Appearance(index));
        }
        let date = Spot::entry(*widget, "M");
        findings.rules.set_apart(date, Part::WidgetDate(index));
    }
}
