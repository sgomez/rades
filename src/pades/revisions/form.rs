//! The fields of a revision and where they are.

use std::borrow::Cow;

use super::State;
use crate::pdf::{Cursor, Id, Object, PdfError, Reader, Spot, decode_text};

/// An entry that a field takes from the closest one above it if it has none.
#[derive(Clone, Copy)]
pub(super) enum Entry {
    Type,
    Value,
    RichValue,
    Selected,
    Style,
    Alignment,
}

/// Their keys, in the order of [`Entry`].
const INHERITED: [&str; 6] = ["FT", "V", "RV", "I", "DA", "Q"];

/// A field, terminal or not.
pub(super) struct Node {
    /// The partial name.
    pub(super) name: String,
    /// Its own entries of those that are inherited.
    entries: [Option<Object>; INHERITED.len()],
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

/// A terminal field.
pub(super) struct Field<'n> {
    pub(super) node: &'n Node,
    pub(super) name: String,
    /// The objects from the root of the form to it, itself included.
    pub(super) path: Vec<Id>,
    /// Its entries, own or inherited, and the index in `path` of who has them.
    entries: [Option<(usize, &'n Object)>; INHERITED.len()],
}

impl Field<'_> {
    pub(super) fn value(&self, entry: Entry) -> Option<&Object> {
        self.entries[entry as usize].map(|(_, value)| value)
    }

    /// The index in `path` of the field that has the entry.
    pub(super) fn holder(&self, entry: Entry) -> Option<usize> {
        self.entries[entry as usize].map(|(holder, _)| holder)
    }
}

impl Entry {
    pub(super) fn key(self) -> &'static str {
        INHERITED[self as usize]
    }
}

/// The fields of the tree with their full names, terminal or not, each before those below it.
pub(super) fn nodes<'n>(
    reader: &Reader<'_>,
    tree: &'n [Node],
) -> Result<Vec<(String, &'n Node)>, PdfError> {
    let mut found = Vec::new();
    name_all(reader, tree, "", &mut found)?;
    Ok(found)
}

fn name_all<'n>(
    reader: &Reader<'_>,
    tree: &'n [Node],
    above: &str,
    found: &mut Vec<(String, &'n Node)>,
) -> Result<(), PdfError> {
    for node in tree {
        let name = full_name(above, node);
        reader.budget.spend(name.len())?;
        found.push((name.clone(), node));
        name_all(reader, &node.kids, &name, found)?;
    }
    Ok(())
}

fn full_name(above: &str, node: &Node) -> String {
    match above {
        "" => node.name.clone(),
        above => format!("{above}.{}", node.name),
    }
}

/// The terminal fields of the tree, in its order.
pub(super) fn terminals<'n>(
    reader: &Reader<'_>,
    tree: &'n [Node],
) -> Result<Vec<Field<'n>>, PdfError> {
    let mut fields = Vec::new();
    for node in tree {
        let root = Field {
            node,
            name: String::new(),
            path: Vec::new(),
            entries: [None; INHERITED.len()],
        };
        descend(reader, node, &root, &mut fields)?;
    }
    Ok(fields)
}

fn descend<'n>(
    reader: &Reader<'_>,
    node: &'n Node,
    parent: &Field<'n>,
    fields: &mut Vec<Field<'n>>,
) -> Result<(), PdfError> {
    let name = full_name(&parent.name, node);
    reader.budget.spend(name.len())?;
    let level = parent.path.len();
    let mut entries = parent.entries;
    for (inherited, own) in entries.iter_mut().zip(&node.entries) {
        *inherited = own.as_ref().map(|own| (level, own)).or(*inherited);
    }
    let field = Field {
        node,
        name,
        path: [&parent.path[..], &[node.id]].concat(),
        entries,
    };
    for kid in &node.kids {
        descend(reader, kid, &field, fields)?;
    }
    if node.kids.is_empty() {
        fields.push(field);
    }
    Ok(())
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
    let name = match field.child(reader, "T")?.as_ref().map(Cursor::value) {
        Some(Object::Str(name)) => decode_text(name),
        _ => String::new(),
    };
    let mut entries = [const { None }; INHERITED.len()];
    if let Object::Dict(dict) = field.value() {
        for (entry, key) in entries.iter_mut().zip(INHERITED) {
            // As it is written, since a stream is only known by its reference.
            if reader.lookup(dict, key)?.is_some() {
                *entry = dict.get(key)?.cloned();
            }
        }
        entries[Entry::Type as usize] = reader.lookup(dict, "FT")?.map(Cow::into_owned);
    }
    Ok(Node {
        name,
        entries,
        id,
        spot,
        widgets,
        kids,
    })
}
