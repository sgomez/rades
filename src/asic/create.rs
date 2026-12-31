//! Making a container, and writing one whole.

use std::collections::BTreeMap;

use der::DateTime;

use super::open::{MIMETYPE_E, MIMETYPE_S};
use super::{AsicError, Container, Form, manifest, names};
use crate::Error;
use crate::zip::{self, DosTime, Entry, Method, NewEntry};

/// A file to put in a container: its name there, its MIME type and its bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataObject {
    pub(super) name: String,
    pub(super) mime_type: String,
    pub(super) content: Vec<u8>,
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
            mimetype: None,
            deviations: Vec::new(),
            comment: Vec::new(),
        })
    }

    /// A new, unsigned ASiC-E holding `data_objects`, to be written as an `.asice`, with the
    /// `META-INF/manifest.xml` that lists them in this order; the manifest is never signed.
    ///
    /// # Errors
    /// - [`AsicError::EmptyContainer`] if `data_objects` is empty.
    /// - [`AsicError::InvalidName`] as in [`Container::new_s`], subfolders allowed.
    /// - [`AsicError::RepeatedName`] if two names differ only in case, or not at all.
    pub fn new_e(data_objects: Vec<DataObject>) -> Result<Self, Error> {
        if data_objects.is_empty() {
            return Err(AsicError::EmptyContainer.into());
        }
        for (i, object) in data_objects.iter().enumerate() {
            names::check(&object.name)?;
            let lowercase = object.name.to_lowercase();
            if data_objects[..i]
                .iter()
                .any(|earlier| earlier.name.to_lowercase() == lowercase)
            {
                return Err(AsicError::RepeatedName {
                    name: object.name.clone(),
                }
                .into());
            }
        }
        let manifest = manifest::new(
            data_objects
                .iter()
                .map(|o| (o.name.as_str(), o.mime_type.as_str())),
        );
        let mut media_types = BTreeMap::new();
        let mut entries = Vec::with_capacity(data_objects.len() + 1);
        for object in data_objects {
            media_types.insert(object.name.clone(), object.mime_type);
            entries.push(Entry::new(object.name, object.content));
        }
        entries.push(Entry::new(names::MANIFEST.to_owned(), manifest));
        Ok(Self {
            form: Form::Extended,
            media_types,
            entries,
            mimetype: None,
            deviations: Vec::new(),
            comment: Vec::new(),
        })
    }

    /// What rades writes in `mimetype`.
    pub(super) fn media_type(&self) -> &'static str {
        match self.form {
            Form::Simple => MIMETYPE_S,
            Form::Extended => MIMETYPE_E,
        }
    }

    /// The whole container: `mimetype` first and stored, each entry read copied, every new one
    /// deflated, the new ones dated `time`, and the archive comment last.
    pub(super) fn write(&self, time: DateTime) -> Result<Vec<u8>, Error> {
        let entries: Vec<NewEntry> = std::iter::once(NewEntry::Made {
            name: names::MIMETYPE,
            content: self.media_type().as_bytes(),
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
