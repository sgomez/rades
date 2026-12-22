//! Signatures, document time stamps and empty signature fields that a revision adds.

use std::collections::{HashMap, HashSet};

use super::State;
use super::change::Change;
use super::classify::Findings;
use super::form::Node;
use crate::pades::fields::SignatureField;
use crate::pades::{FieldSignature, SignatureContent};
use crate::pdf::{self, Cursor, Id, PdfError, Spot};

/// What signing may change in the widget of a field that was empty.
const OF_WIDGET: [&str; 8] = ["AP", "AS", "DA", "F", "M", "MK", "P", "Rect"];

/// The fields that hold a signature or a document time stamp, and what they hold.
pub(super) fn signatures(
    fields: &[SignatureField],
) -> impl Iterator<Item = (&SignatureField, &FieldSignature)> {
    let signed = fields
        .iter()
        .filter_map(|field| Some((field, field.signature()?)));
    signed.filter(|(_, signature)| *signature.content() != SignatureContent::Unfilled)
}

/// The fields with a signature that no field had before.
pub(super) fn made<'s>(
    before: &'s State<'_>,
    after: &'s State<'_>,
) -> impl Iterator<Item = &'s SignatureField> {
    let earlier: HashSet<_> = signatures(&before.form.fields)
        .map(|(_, signature)| signature.contents())
        .collect();
    signatures(&after.form.fields)
        .filter(move |(_, signature)| !earlier.contains(signature.contents()))
        .map(|(field, _)| field)
}

/// The signature fields that a revision adds or fills, by their objects.
#[derive(Default)]
struct Touched {
    new: HashSet<Id>,
    filled: HashSet<Id>,
}

pub(super) fn find(
    before: &State<'_>,
    after: &State<'_>,
    tree: &[Node],
    findings: &mut Findings,
) -> Result<(), PdfError> {
    let mut signed_before: HashMap<&str, bool> = HashMap::new();
    for field in &before.form.fields {
        signed_before.entry(field.name()).or_default();
    }
    for (field, _) in signatures(&before.form.fields) {
        signed_before.insert(field.name(), true);
    }
    let made: HashSet<_> = made(before, after).map(SignatureField::object).collect();
    let mut touched = Touched::default();
    for field in &after.form.fields {
        let Some(id) = field.object() else {
            continue;
        };
        let name = field.name().to_owned();
        let new_field = !before.form.names.contains(&name);
        let was_empty = signed_before.get(name.as_str()) == Some(&false);
        let change = match field.signature() {
            None if new_field => Change::SignatureFieldAdded { field: name },
            Some(signature) if made.contains(&Some(id)) && (new_field || was_empty) => {
                explain_certification(before, after, field, signature, findings)?;
                match signature.content() {
                    // Only a token makes a time stamp, whatever its /SubFilter says.
                    SignatureContent::TimeStamp(_) => {
                        Change::DocumentTimeStampAdded { field: name }
                    }
                    _ => Change::SignatureAdded {
                        field: name,
                        new_field,
                    },
                }
            }
            _ => continue,
        };
        findings.changes.push(change);
        let fields = if new_field {
            &mut touched.new
        } else {
            &mut touched.filled
        };
        fields.insert(id);
    }
    let mut widgets = HashSet::new();
    for node in tree {
        explain_field(node, &touched, &mut widgets, findings);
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
    if touched.filled.contains(&node.id) {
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

/// Leaves out the `/Perms` that names a new certification, if there was none.
fn explain_certification(
    before: &State<'_>,
    after: &State<'_>,
    field: &SignatureField,
    signature: &FieldSignature,
    findings: &mut Findings,
) -> Result<(), PdfError> {
    let reader = before.reader();
    let perms = Cursor::catalog(&reader)?.child(&reader, "Perms")?;
    let earlier = perms
        .map(|perms| perms.child(&reader, "DocMDP"))
        .transpose()?;
    if signature.certification().is_none() || earlier.flatten().is_some() {
        return Ok(());
    }
    let reader = after.reader();
    let Some(perms) = Cursor::catalog(&reader)?.child(&reader, "Perms")? else {
        return Ok(());
    };
    let named = perms.child(&reader, "DocMDP")?;
    let named = named.and_then(|signature| signature.id());
    // Without an object of its own, the field is the holder.
    let holder = field.holder().filter(|id| field.object() != Some(*id));
    if named.is_some() && named == holder {
        findings.rules.explain(perms.entry("DocMDP"));
    }
    Ok(())
}
