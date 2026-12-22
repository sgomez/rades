//! Where they are in one revision.

use std::collections::HashSet;

use super::What;
use crate::pades::revisions::annotations::Side;
use crate::pades::revisions::form::Node;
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

/// One of them, and what it is matched by.
#[derive(Clone)]
pub(super) struct Item {
    pub(super) what: What,
    pub(super) entry: &'static str,
    /// The object that has it, but for the catalog and the trees.
    pub(super) id: Option<Id>,
    pub(super) owner: String,
    pub(super) value: Object,
}

pub(super) struct Scan<'r, 'p> {
    reader: &'r Reader<'p>,
    pub(super) items: Vec<Item>,
    /// The entries that the items are in.
    pub(super) spots: Vec<Spot>,
    /// Whether the `/A` of an annotation is a script.
    pub(super) script_annotation: bool,
    seen: HashSet<Id>,
}

impl<'r, 'p> Scan<'r, 'p> {
    pub(super) fn new(reader: &'r Reader<'p>) -> Self {
        Self {
            reader,
            items: Vec::new(),
            spots: Vec::new(),
            script_annotation: false,
            seen: HashSet::new(),
        }
    }

    pub(super) fn document(&mut self, tree: &[Node], side: Option<&Side>) -> Result<(), PdfError> {
        self.catalog()?;
        self.fields(tree, "")?;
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
                self.push((what, key), None, String::new(), value.clone())?;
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
        if matches!(node, Object::Ref(id) if !self.seen.insert(*id)) {
            return Ok(());
        }
        let reader = self.reader;
        let node = reader.follow(node)?;
        reader.budget.spend(node.size())?;
        let Object::Dict(dict) = &*node else {
            return self.push(of, None, String::new(), node.into_owned());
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
                        self.push(of, None, name, value.clone())?;
                    }
                }
                // What a node should not have is not left out.
                _ => {
                    let key = String::from_utf8_lossy(key).into_owned();
                    self.push(of, None, key, value.clone())?;
                }
            }
        }
        Ok(())
    }

    fn fields(&mut self, nodes: &[Node], above: &str) -> Result<(), PdfError> {
        for node in nodes {
            let name = format!("{above}.{}", node.name);
            for id in std::iter::once(node.id).chain(node.widgets.iter().copied()) {
                if self.seen.insert(id) {
                    self.object(Some(id), &Object::Ref(id), &name)?;
                }
            }
            self.fields(&node.kids, &name)?;
        }
        Ok(())
    }

    fn pages(&mut self, side: &Side) -> Result<(), PdfError> {
        let reader = self.reader;
        let pages = side.pages.iter().zip(&side.annotations);
        for ((page, annotations), number) in pages.zip(&side.numbers) {
            let object = Object::Ref(page.id);
            let object = reader.follow(&object)?;
            if let Object::Dict(dict) = &*object {
                for (key, what) in OF_PAGE {
                    self.entry((what, key), dict, Some(page.id), number)?;
                }
            }
            for annotation in annotations {
                if annotation.id.is_none_or(|id| self.seen.insert(id)) {
                    let owner = format!("{number} {}", annotation.key);
                    self.object(annotation.id, &annotation.value, &owner)?;
                }
            }
        }
        Ok(())
    }

    /// A field, a widget or another annotation.
    fn object(&mut self, id: Option<Id>, value: &Object, owner: &str) -> Result<(), PdfError> {
        let reader = self.reader;
        let object = reader.follow(value)?;
        let Object::Dict(dict) = &*object else {
            return Ok(());
        };
        for (key, what) in OF_OBJECT {
            self.entry((what, key), dict, id, owner)?;
        }
        let subtype = reader.lookup(dict, "Subtype")?;
        if subtype.is_some_and(|subtype| *subtype == Object::name("FileAttachment")) {
            self.entry((What::Attachment, "FS"), dict, id, owner)?;
        }
        let Some(action) = dict.get("A")? else {
            return Ok(());
        };
        if self.is_script(action)? {
            self.script_annotation = true;
            self.spots.extend(id.map(|id| Spot::entry(id, "A")));
            self.push((What::Script, "A"), id, owner.to_owned(), action.clone())?;
        }
        Ok(())
    }

    fn entry(
        &mut self,
        (what, key): (What, &'static str),
        dict: &Dict,
        id: Option<Id>,
        owner: &str,
    ) -> Result<(), PdfError> {
        if let Some(value) = present(self.reader, dict, key)? {
            self.spots.extend(id.map(|id| Spot::entry(id, key)));
            self.push((what, key), id, owner.to_owned(), value.clone())?;
        }
        Ok(())
    }

    fn push(
        &mut self,
        (what, entry): (What, &'static str),
        id: Option<Id>,
        owner: String,
        value: Object,
    ) -> Result<(), PdfError> {
        self.reader.budget.spend(owner.len() + value.size())?;
        self.items.push(Item {
            what,
            entry,
            id,
            owner,
            value,
        });
        Ok(())
    }

    /// Whether an action, or one that follows it, runs JavaScript.
    fn is_script(&self, action: &Object) -> Result<bool, PdfError> {
        let reader = self.reader;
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
