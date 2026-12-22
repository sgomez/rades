//! Where they are in one revision.

use std::collections::{HashMap, HashSet};

use super::What;
use crate::pades::revisions::annotations::Side;
use crate::pades::revisions::form::{self, Node};
use crate::pdf::{Cursor, Dict, Id, MAX_NESTING, Object, PdfError, Reader, Spot, decode_text};

/// The trees of `/Names` that have them.
const TREES: [(&str, What); 2] = [
    ("JavaScript", What::Script),
    ("EmbeddedFiles", What::Attachment),
];
const OF_CATALOG: [(&str, What); 5] = [
    ("OpenAction", What::AutomaticAction),
    ("AA", What::AutomaticAction),
    ("AF", What::Attachment),
    ("OCProperties", What::OptionalContent),
    ("OutputIntents", What::OutputIntent),
];
const OF_PAGE: [(&str, What); 3] = [
    ("AA", What::AutomaticAction),
    ("AF", What::Attachment),
    ("OutputIntents", What::OutputIntent),
];
/// Of a field, a widget or another annotation, besides its `/A`.
const OF_OBJECT: [(&str, What); 2] = [("AA", What::AutomaticAction), ("AF", What::Attachment)];

/// Who has some of them.
#[derive(Clone, Default)]
struct Owner {
    /// Its object, unless it is the catalog or a tree.
    id: Option<Id>,
    /// What tells it from the others.
    name: String,
    field: Option<String>,
    /// Whether only its object tells if it is one of the other revision.
    is_alone: bool,
}

/// One of them, and what it is matched by.
#[derive(Clone)]
pub(super) struct Item {
    pub(super) what: What,
    pub(super) entry: &'static str,
    /// The page or annotation that has it, if only its object tells which it was.
    pub(super) id: Option<Id>,
    /// The full name of the field that has it.
    pub(super) field: Option<String>,
    pub(super) owner: String,
    pub(super) value: Object,
}

pub(super) struct Scan<'r, 'p> {
    reader: &'r Reader<'p>,
    pub(super) items: Vec<Item>,
    /// The entries of the catalog that the items are in.
    pub(super) spots: Vec<Spot>,
    /// The objects of each owner.
    pub(super) owners: HashMap<String, Vec<Id>>,
    /// The nodes of the trees.
    nodes: HashSet<Id>,
    seen: HashSet<Id>,
}

impl<'r, 'p> Scan<'r, 'p> {
    pub(super) fn new(reader: &'r Reader<'p>) -> Self {
        Self {
            reader,
            items: Vec::new(),
            spots: Vec::new(),
            owners: HashMap::new(),
            nodes: HashSet::new(),
            seen: HashSet::new(),
        }
    }

    pub(super) fn document(&mut self, tree: &[Node], side: Option<&Side>) -> Result<(), PdfError> {
        self.catalog()?;
        self.fields(tree)?;
        if let Some(side) = side {
            self.pages(side)?;
        }
        Ok(())
    }

    fn catalog(&mut self) -> Result<(), PdfError> {
        let reader = self.reader;
        let catalog = Cursor::catalog(reader)?;
        for (key, what) in OF_CATALOG {
            let Some(dict) = dictionary(catalog.value()) else {
                continue;
            };
            if let Some(value) = present(reader, dict, key)? {
                self.spots.push(catalog.entry(key));
                self.push((what, key), Owner::default(), value.clone())?;
            }
        }
        let Some(names) = catalog.child(reader, "Names")? else {
            return Ok(());
        };
        for (key, what) in TREES {
            if let Some(tree) = names.child(reader, key)? {
                self.spots.push(names.entry(key));
                self.tree((what, key), tree.value(), 0)?;
            }
        }
        Ok(())
    }

    /// The entries of a name tree, however they are split into nodes.
    fn tree(
        &mut self,
        of: (What, &'static str),
        node: &Object,
        depth: usize,
    ) -> Result<(), PdfError> {
        if depth > MAX_NESTING {
            return Err(PdfError::Limit("the nesting of objects"));
        }
        if matches!(node, Object::Ref(id) if !self.nodes.insert(*id)) {
            return Ok(());
        }
        let reader = self.reader;
        let node = reader.follow(node)?;
        reader.budget.spend(node.size())?;
        let Object::Dict(dict) = &*node else {
            return self.push(of, Owner::default(), node.into_owned());
        };
        for (key, value) in dict.entries() {
            let items = reader.follow(value)?;
            match (key.as_slice(), &*items) {
                (b"Limits", _) => {}
                (b"Kids", Object::Array(kids)) => {
                    for kid in kids {
                        self.tree(of, kid, depth + 1)?;
                    }
                }
                (b"Names", Object::Array(pairs)) => {
                    for pair in pairs.chunks(2) {
                        let name = match &*reader.follow(&pair[0])? {
                            Object::Str(name) => decode_text(name),
                            _ => String::new(),
                        };
                        let value = pair.get(1).unwrap_or(&Object::Null);
                        self.push(of, Owner::of_tree(name), value.clone())?;
                    }
                }
                // What a node should not have is not left out.
                _ => {
                    let key = String::from_utf8_lossy(key).into_owned();
                    self.push(of, Owner::of_tree(key), value.clone())?;
                }
            }
        }
        Ok(())
    }

    fn fields(&mut self, tree: &[Node]) -> Result<(), PdfError> {
        let mut times: HashMap<String, usize> = HashMap::new();
        for (field, node) in form::nodes(self.reader, tree)? {
            // Others may have the same name.
            let time = times.entry(field.clone()).or_default();
            *time += 1;
            let ids = std::iter::once(node.id).chain(node.widgets.iter().copied());
            for (index, id) in ids.enumerate() {
                if self.seen.insert(id) {
                    let owner = Owner {
                        id: Some(id),
                        name: format!("field {time} {index} {field}"),
                        field: Some(field.clone()),
                        is_alone: false,
                    };
                    self.object(&Object::Ref(id), &owner)?;
                }
            }
        }
        Ok(())
    }

    fn pages(&mut self, side: &Side) -> Result<(), PdfError> {
        let reader = self.reader;
        let mut placed = Vec::new();
        let pages = side.pages.iter().zip(&side.annotations);
        for ((page, annotations), (number, paired)) in
            pages.zip(side.numbers.iter().zip(&side.paired))
        {
            let object = Object::Ref(page.id);
            let object = reader.follow(&object)?;
            let owner = Owner {
                id: Some(page.id),
                name: format!("page {number}"),
                field: None,
                is_alone: !paired,
            };
            self.own(&owner)?;
            if let Object::Dict(dict) = &*object {
                for (key, what) in OF_PAGE {
                    if let Some(value) = present(reader, dict, key)? {
                        self.push((what, key), owner.clone(), value.clone())?;
                    }
                }
            }
            for annotation in annotations {
                let Some(pair) = annotation.pair else {
                    continue;
                };
                if annotation.id.is_none_or(|id| !self.seen.contains(&id)) {
                    placed.extend(annotation.id);
                    let owner = Owner {
                        id: annotation.id,
                        name: format!("annotation {pair}"),
                        ..Owner::default()
                    };
                    self.object(&annotation.value, &owner)?;
                }
            }
        }
        // One that stays on another page is neither added nor removed.
        self.seen.extend(placed);
        let alone = side.annotations.iter().flatten();
        for (at, annotation) in alone.enumerate().filter(|(_, one)| one.pair.is_none()) {
            if annotation.id.is_none_or(|id| self.seen.insert(id)) {
                let owner = Owner {
                    id: annotation.id,
                    name: format!("{} {at}", side.name),
                    field: None,
                    is_alone: true,
                };
                self.object(&annotation.value, &owner)?;
            }
        }
        Ok(())
    }

    /// Notes the object of an owner.
    fn own(&mut self, owner: &Owner) -> Result<(), PdfError> {
        self.reader.budget.spend(owner.name.len())?;
        let ids = self.owners.entry(owner.name.clone()).or_default();
        ids.extend(owner.id);
        Ok(())
    }

    /// A field, a widget or another annotation.
    fn object(&mut self, value: &Object, owner: &Owner) -> Result<(), PdfError> {
        self.own(owner)?;
        let object = self.reader.follow(value)?;
        let Object::Dict(dict) = &*object else {
            return Ok(());
        };
        for (what, key) in apart(self.reader, dict)? {
            if let Some(value) = dict.get(key)? {
                self.push((what, key), owner.clone(), value.clone())?;
            }
        }
        Ok(())
    }

    fn push(
        &mut self,
        (what, entry): (What, &'static str),
        owner: Owner,
        value: Object,
    ) -> Result<(), PdfError> {
        let field = owner.field.as_ref().map_or(0, String::len);
        let size = owner.name.len() + field + value.size();
        self.reader.budget.spend(size)?;
        self.items.push(Item {
            what,
            entry,
            id: owner.id.filter(|_| owner.is_alone),
            field: owner.field,
            owner: owner.name,
            value,
        });
        Ok(())
    }
}

impl Owner {
    fn of_tree(name: String) -> Self {
        Self {
            name,
            ..Self::default()
        }
    }
}

/// The entries of a field, a widget or another annotation that are compared here.
pub(in crate::pades::revisions) fn apart(
    reader: &Reader<'_>,
    dict: &Dict,
) -> Result<Vec<(What, &'static str)>, PdfError> {
    let mut found = Vec::new();
    for (key, what) in OF_OBJECT {
        if present(reader, dict, key)?.is_some() {
            found.push((what, key));
        }
    }
    let subtype = reader.lookup(dict, "Subtype")?;
    let has_file = subtype.is_some_and(|subtype| *subtype == Object::name("FileAttachment"));
    if has_file && present(reader, dict, "FS")?.is_some() {
        found.push((What::Attachment, "FS"));
    }
    if let Some(action) = dict.get("A")? {
        if is_script(reader, action)? {
            found.push((What::Script, "A"));
        }
    }
    Ok(found)
}

/// The entries of an annotation that are not `apart` only for what they hold.
pub(in crate::pades::revisions) fn plain(
    dict: &Dict,
    apart: &[(What, &'static str)],
) -> Vec<&'static str> {
    let has = |key: &str| dict.entries().any(|(name, _)| name == key.as_bytes());
    let is_apart = |key| apart.iter().any(|(_, entry)| *entry == key);
    let keys = ["A", "FS"].into_iter();
    keys.filter(|key| has(key) && !is_apart(*key)).collect()
}

/// Whether an action, or one that follows it, runs JavaScript.
fn is_script(reader: &Reader<'_>, action: &Object) -> Result<bool, PdfError> {
    let mut pending = vec![action.clone()];
    let mut seen = HashSet::new();
    while let Some(action) = pending.pop() {
        if matches!(action, Object::Ref(id) if !seen.insert(id)) {
            continue;
        }
        let action = reader.follow(&action)?;
        reader.budget.spend(action.size())?;
        match &*action {
            Object::Array(actions) => pending.extend(actions.iter().cloned()),
            Object::Dict(dict) => {
                let kind = reader.lookup(dict, "S")?;
                if kind.is_some_and(|kind| *kind == Object::name("JavaScript"))
                    || reader.lookup(dict, "JS")?.is_some()
                {
                    return Ok(true);
                }
                pending.extend(dict.get("Next")?.cloned());
            }
            _ => {}
        }
    }
    Ok(false)
}

/// The value of `key` as written, `None` if it is missing or null.
fn present<'d>(
    reader: &Reader<'_>,
    dict: &'d Dict,
    key: &str,
) -> Result<Option<&'d Object>, PdfError> {
    let found = reader.lookup(dict, key)?.is_some();
    Ok(dict.get(key)?.filter(|_| found))
}

fn dictionary(object: &Object) -> Option<&Dict> {
    match object {
        Object::Dict(dict) => Some(dict),
        _ => None,
    }
}

/// Whether a `/Names` dictionary has nothing but the trees read here.
pub(super) fn holds_only_trees(names: &Cursor) -> bool {
    dictionary(names.value()).is_some_and(|dict| {
        let tree = |key: &[u8]| TREES.iter().any(|(tree, _)| tree.as_bytes() == key);
        dict.entries().all(|(key, _)| tree(key))
    })
}
