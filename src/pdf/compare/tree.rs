//! The page tree, with what each page shows.

use std::collections::HashSet;
use std::rc::Rc;

use crate::pdf::object::{Dict, Id, Object};
use crate::pdf::reader::Reader;
use crate::pdf::spot::Step;
use crate::pdf::{MAX_NESTING, PdfError};

/// The entries that a page inherits, and then the others that tell what it shows.
pub(super) const SHOWN: [&str; 10] = [
    "Resources",
    "MediaBox",
    "CropBox",
    "Rotate",
    "Contents",
    "BleedBox",
    "TrimBox",
    "ArtBox",
    "UserUnit",
    "Group",
];
const INHERITED: usize = 4;

/// What says how the tree is made, in a page and in a node over pages.
pub(super) const OF_PAGE: [&str; 2] = ["Type", "Parent"];
const OF_NODE: [&str; 4] = ["Type", "Parent", "Kids", "Count"];

pub(super) fn of_node() -> impl Iterator<Item = &'static str> {
    OF_NODE
        .into_iter()
        .chain(SHOWN[..INHERITED].iter().copied())
}

type Shown = [Option<Rc<Object>>; SHOWN.len()];

pub(super) struct Page {
    pub(super) id: Id,
    /// The values of [`SHOWN`], its own or inherited.
    pub(super) shown: Shown,
    /// The steps to it from the root of the tree.
    pub(super) steps: Vec<Step>,
}

pub(super) struct Node {
    pub(super) id: Id,
    pub(super) steps: Vec<Step>,
    /// Whether it has more than what makes the tree.
    pub(super) more: bool,
}

pub(super) struct Tree {
    pub(super) pages: Vec<Page>,
    pub(super) root: Id,
    /// All of them, the root included.
    pub(super) nodes: Vec<Node>,
}

/// `None` if the tree has a fault that readers may take in different ways.
pub(super) fn read(reader: &Reader<'_>) -> Result<Option<Tree>, PdfError> {
    let Ok(Some(&Object::Ref(root))) = reader.pdf.catalog.get("Pages") else {
        return Ok(None);
    };
    let mut reading = Reading {
        reader,
        seen: HashSet::new(),
        tree: Tree {
            pages: Vec::new(),
            root,
            nodes: Vec::new(),
        },
    };
    match reading.node(root, None, &Shown::default(), &[]) {
        Ok(_) => Ok(Some(reading.tree)),
        Err(error @ PdfError::Limit(_)) => Err(error),
        Err(_) => Ok(None),
    }
}

struct Reading<'r, 'p> {
    reader: &'r Reader<'p>,
    seen: HashSet<Id>,
    tree: Tree,
}

impl Reading<'_, '_> {
    /// Reads a node or a page, and gives how many pages it has.
    fn node(
        &mut self,
        id: Id,
        parent: Option<Id>,
        inherited: &Shown,
        steps: &[Step],
    ) -> Result<i64, PdfError> {
        if steps.len() > 2 * MAX_NESTING {
            return Err(PdfError::Limit("the nesting of pages"));
        }
        if !self.seen.insert(id) {
            return Err(PdfError::ReferenceLoop { object: id.0 });
        }
        let reference = Object::Ref(id);
        let found = self.reader.find(&reference)?;
        let Object::Dict(dict) = &*found.object else {
            return Err(PdfError::InvalidEntry("/Kids"));
        };
        if found.id != Some(id) || found.data.is_some() {
            return Err(PdfError::InvalidEntry("/Kids"));
        }
        let size: usize = steps.iter().map(Step::size).sum();
        self.reader.budget.spend(dict.size() + size)?;
        // Some readers inherit through it.
        if dict.get("Parent")? != parent.map(Object::Ref).as_ref() {
            return Err(PdfError::InvalidEntry("/Parent"));
        }
        let kids = self.reader.lookup(dict, "Kids")?;
        let kind = Object::name(if kids.is_some() { "Pages" } else { "Page" });
        if self.reader.lookup(dict, "Type")?.as_deref() != Some(&kind) {
            return Err(PdfError::InvalidEntry("/Type"));
        }
        let mut shown = inherited.clone();
        let own = if kids.is_some() {
            INHERITED
        } else {
            SHOWN.len()
        };
        for (key, value) in SHOWN[..own].iter().zip(&mut shown) {
            if self.reader.lookup(dict, key)?.is_some() {
                *value = dict.get(key)?.cloned().map(Rc::new);
            }
        }
        let steps = steps.to_vec();
        let Some(kids) = kids else {
            self.tree.pages.push(Page { id, shown, steps });
            return Ok(1);
        };
        let more = has_more(dict);
        self.tree.nodes.push(Node {
            id,
            steps: steps.clone(),
            more,
        });
        let Object::Array(kids) = &*kids else {
            return Err(PdfError::InvalidEntry("/Kids"));
        };
        let mut count = 0;
        for (index, kid) in kids.iter().enumerate() {
            let &Object::Ref(child) = kid else {
                return Err(PdfError::InvalidEntry("/Kids"));
            };
            let here = [Step::Key(b"Kids".to_vec()), Step::Index(index)];
            count += self.node(child, Some(id), &shown, &[&steps[..], &here].concat())?;
        }
        // Some readers find a page by it.
        if self.reader.lookup(dict, "Count")?.as_deref() != Some(&Object::Int(count)) {
            return Err(PdfError::InvalidEntry("/Count"));
        }
        Ok(count)
    }
}

fn has_more(node: &Dict) -> bool {
    let known = |key: &[u8]| of_node().any(|known| known.as_bytes() == key);
    node.entries().any(|(key, _)| !known(key))
}
