//! What comes with a field that a revision adds or signs, which is no other change.

use std::collections::HashSet;

use super::State;
use super::classify::Findings;
use super::form::Node;
use crate::pdf::{self, Cursor, Id, PdfError, Spot};

/// What signing may change in the widget of a field that was empty.
const OF_WIDGET: [&str; 8] = ["AP", "AS", "DA", "F", "M", "MK", "P", "Rect"];

/// The fields that a revision adds, of any type, or signs, by their objects.
#[derive(Default)]
pub(super) struct Touched {
    pub(super) new: HashSet<Id>,
    pub(super) signed: HashSet<Id>,
}

/// Leaves out of the comparison what comes with the fields `touched`.
pub(super) fn explain(
    after: &State<'_>,
    tree: &[Node],
    touched: &Touched,
    findings: &mut Findings,
) -> Result<(), PdfError> {
    let mut widgets = HashSet::new();
    for node in tree {
        explain_field(node, touched, &mut widgets, findings);
    }
    explain_annotations(after, &widgets, findings)
}

/// Leaves out the fields added and what signing changed in those filled, and gathers their widgets.
fn explain_field(
    node: &Node,
    touched: &Touched,
    widgets: &mut HashSet<Id>,
    findings: &mut Findings,
) {
    if touched.new.contains(&node.id) {
        widgets.extend(&node.widgets);
    }
    if node.all(&|field| touched.new.contains(&field.id)) {
        findings.rules.explain(node.spot.clone());
    }
    if touched.signed.contains(&node.id) {
        findings.rules.explain(Spot::entry(node.id, "V"));
        for widget in &node.widgets {
            for key in OF_WIDGET {
                findings.rules.explain(Spot::entry(*widget, key));
            }
        }
        widgets.extend(&node.widgets);
    }
    for kid in &node.kids {
        explain_field(kid, touched, widgets, findings);
    }
}

/// Leaves the `widgets` out of the annotations of the pages.
fn explain_annotations(
    after: &State<'_>,
    widgets: &HashSet<Id>,
    findings: &mut Findings,
) -> Result<(), PdfError> {
    if widgets.is_empty() {
        return Ok(());
    }
    let reader = after.reader();
    // Without its pages, a change in them is unrecognized.
    let pages = pdf::pages(&reader, &after.pdf.catalog).unwrap_or_default();
    for page in pages {
        let annotations = Cursor::object(&reader, page.id)?.child(&reader, "Annots")?;
        let items = annotations.iter().flat_map(Cursor::references);
        for (spot, _) in items.filter(|(_, id)| widgets.contains(id)) {
            findings.rules.explain(spot);
        }
    }
    Ok(())
}
