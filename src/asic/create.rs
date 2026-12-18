//! Making a container, and writing one whole.

use std::collections::BTreeMap;

use der::DateTime;

use super::open::{MIMETYPE_E, MIMETYPE_S};
use super::{AsicError, Container, Form, names};
use crate::Error;
use crate::zip::{self, DosTime, Entry, Method, NewEntry};

/// A file to put in a container: its name there, its MIME type and its bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataObject {
    name: String,
    mime_type: String,
    content: Vec<u8>,
}

impl DataObject {
    /// rades never sniffs the MIME type; the container checks the name when the object enters it.
    #[must_use]
    pub fn new(
        name: impl Into<String>,
        mime_type: impl Into<String>,
        content: impl Into<Vec<u8>>,
    ) -> Self {
        Self {
            name: name.into(),
            mime_type: mime_type.into(),
            content: content.into(),
        }
    }
}

impl Container {
    /// A new, unsigned ASiC-S holding `data_object`, to be written as an `.asics`.
    ///
    /// # Errors
    /// [`AsicError::InvalidName`] if the name is empty, absolute,
    /// has an empty or `..` segment, is under `META-INF/`, is `mimetype` or is in a subfolder:
    /// an ASiC-S keeps its data object at the root (EN 319 162-1, 4.3.3.2).
    pub fn new_s(data_object: DataObject) -> Result<Self, Error> {
        let DataObject {
            name,
            mime_type,
            content,
        } = data_object;
        names::check(&name)?;
        if name.contains('/') {
            return Err(AsicError::InvalidName { name }.into());
        }
        Ok(Self {
            form: Form::Simple,
            media_types: BTreeMap::from([(name.clone(), mime_type)]),
            entries: vec![Entry::new(name, content)],
            deviations: Vec::new(),
            comment: Vec::new(),
        })
    }

    /// The whole container: `mimetype` first and stored, each entry read copied, every new one
    /// deflated, the new ones dated `time`, and the archive comment last.
    pub(super) fn write(&self, time: DateTime) -> Result<Vec<u8>, Error> {
        let mimetype = match self.form {
            Form::Simple => MIMETYPE_S,
            Form::Extended => MIMETYPE_E,
        };
        let entries: Vec<NewEntry> = std::iter::once(NewEntry::Made {
            name: names::MIMETYPE,
            content: mimetype.as_bytes(),
            method: Method::Stored,
        })
        .chain(self.entries.iter().map(|e| match &e.raw {
            Some(raw) => NewEntry::Copied { name: &e.name, raw },
            None => NewEntry::Made {
                name: &e.name,
                content: &e.content,
                method: if e.is_directory() {
                    Method::Stored
                } else {
                    Method::Deflate
                },
            },
        }))
        .collect();
        Ok(zip::write(&entries, &self.comment, DosTime::from(time))?)
    }

    /// Puts `content` at `name`, a new entry in place of the one there or last.
    pub(super) fn put(&mut self, name: &str, content: Vec<u8>) {
        let entry = Entry::new(name.to_owned(), content);
        match self.entries.iter_mut().find(|e| e.name == name) {
            Some(found) => *found = entry,
            None => self.entries.push(entry),
        }
    }
}
