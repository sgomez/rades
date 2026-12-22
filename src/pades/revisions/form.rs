//! The fields of a revision and where they are.

use super::State;
use crate::pdf::{Cursor, Id, Object, PdfError, Reader, Spot};

/// A field, terminal or not.
pub(super) struct Node {
    pub(super) id: Id,
    /// Where the form or its parent refers to it.
    pub(super) spot: Spot,
    /// Its widgets, itself if it has none apart.
    pub(super) widgets: Vec<Id>,
    /// The fields below it, none if it is terminal.
    pub(super) kids: Vec<Node>,
}

impl Node {
    /// Whether every terminal field in it is `known`.
    pub(super) fn all(&self, known: &impl Fn(&Self) -> bool) -> bool {
        match &self.kids[..] {
            [] => known(self),
            kids => kids.iter().all(|kid| kid.all(known)),
        }
    }
}

/// The fields at the root of the form. Opening the revision checked their nesting and loops.
pub(super) fn read(state: &State<'_>) -> Result<Vec<Node>, PdfError> {
    let reader = state.reader();
    let form = Cursor::catalog(&reader)?.child(&reader, "AcroForm")?;
    let fields = form.map(|form| form.child(&reader, "Fields")).transpose()?;
    let fields = fields.flatten();
    let nodes = fields.iter().flat_map(Cursor::references);
    nodes
        .map(|(spot, id)| node(&reader, &Cursor::object(&reader, id)?, spot, id))
        .collect()
}

fn node(reader: &Reader<'_>, field: &Cursor, spot: Spot, id: Id) -> Result<Node, PdfError> {
    let (mut widgets, mut kids) = (Vec::new(), Vec::new());
    let children = field.child(reader, "Kids")?;
    for (spot, id) in children.iter().flat_map(Cursor::references) {
        let kid = Cursor::object(reader, id)?;
        // One without a partial name is a widget of this field.
        if kid.child(reader, "T")?.is_some() {
            kids.push(node(reader, &kid, spot, id)?);
        } else if *kid.value() != Object::Null {
            widgets.push(id);
        }
    }
    if widgets.is_empty() {
        widgets.push(id);
    }
    Ok(Node {
        id,
        spot,
        widgets,
        kids,
    })
}
