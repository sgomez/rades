//! A hash of what a page shows, which tells which pages may be the same.

use std::collections::HashMap;
use std::hash::{DefaultHasher, Hash, Hasher};

use super::decimal;
use super::streams::{self, CODING};
use super::tree::Page;
use crate::pdf::PdfError;
use crate::pdf::object::{Id, Object};
use crate::pdf::reader::Reader;

/// How many arrays, dictionaries and streams inside one another count: enough for an image and its
/// mask in the resources of a page.
const DEPTH: usize = 5;

pub(super) struct Fingerprints<'r, 'p> {
    reader: &'r Reader<'p>,
    /// Those of the objects already read, by the depth left.
    known: HashMap<(Id, usize), Option<u64>>,
}

impl<'r, 'p> Fingerprints<'r, 'p> {
    pub(super) fn new(reader: &'r Reader<'p>) -> Self {
        Self {
            reader,
            known: HashMap::new(),
        }
    }

    pub(super) fn page(&mut self, page: &Page) -> Result<u64, PdfError> {
        let mut hasher = DefaultHasher::new();
        for value in &page.shown {
            let value = value.as_deref().map(|value| self.value(value, DEPTH));
            value.transpose()?.hash(&mut hasher);
        }
        Ok(hasher.finish())
    }

    /// `None` for a null, however deep it is.
    fn value(&mut self, value: &Object, depth: usize) -> Result<Option<u64>, PdfError> {
        let id = match value {
            Object::Ref(id) => Some((*id, depth)),
            _ => None,
        };
        if let Some(known) = id.and_then(|id| self.known.get(&id)) {
            return Ok(*known);
        }
        let hash = self.read(value, depth)?;
        if let Some(id) = id {
            self.known.insert(id, hash);
        }
        Ok(hash)
    }

    fn read(&mut self, value: &Object, depth: usize) -> Result<Option<u64>, PdfError> {
        let found = self.reader.find(value)?;
        let mut hasher = DefaultHasher::new();
        match &*found.object {
            Object::Null => return Ok(None),
            _ if depth == 0 => {}
            Object::Array(items) => {
                items.len().hash(&mut hasher);
                for item in items {
                    self.value(item, depth - 1)?.hash(&mut hasher);
                }
            }
            Object::Dict(dict) => {
                let mut entries: Vec<_> = dict.entries().collect();
                entries.sort_by_key(|(key, _)| key);
                for (key, value) in entries {
                    if found.data.is_some() && CODING.iter().any(|coding| coding.as_bytes() == key)
                    {
                        continue;
                    }
                    if let Some(value) = self.value(value, depth - 1)? {
                        (key, value).hash(&mut hasher);
                    }
                }
                if found.data.is_some() {
                    streams::data(self.reader, &found)?.hash(&mut hasher);
                }
            }
            Object::Str(bytes) | Object::Name(bytes) => bytes.hash(&mut hasher),
            Object::Bool(value) => value.hash(&mut hasher),
            number => decimal(number).hash(&mut hasher),
        }
        Ok(Some(hasher.finish()))
    }
}
