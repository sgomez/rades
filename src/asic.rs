//! ASiC containers (EN 319 162-1): ASiC-S with CAdES or XAdES and ASiC-E with XAdES, in memory.

mod error;
mod list;
mod manifest;
mod names;
mod open;
mod sign;
#[cfg(test)]
mod tests;
mod time_stamp;

pub use crate::zip::ZipError;
pub use error::AsicError;
pub use list::{DataObjectEntry, SignatureFile};
pub use sign::PendingSignature;

use std::collections::BTreeMap;

use crate::Error;
use crate::zip::{self, DosTime, Entry, Method};

/// The namespace of `asic:XAdESSignatures` and `asic:ASiCManifest`.
pub(crate) const NAMESPACE: &str = "http://uri.etsi.org/02918/v1.2.1#";
const MIMETYPE_S: &str = "application/vnd.etsi.asic-s+zip";
const MIMETYPE_E: &str = "application/vnd.etsi.asic-e+zip";

/// The two containers of EN 319 162-1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Form {
    /// ASiC-S: one data object and one signature file.
    Simple,
    /// ASiC-E: data objects and signature files that each cover some of them.
    Extended,
}

/// What a signature file holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SignatureKind {
    /// A CAdES `SignedData`, `*signature*.p7s`.
    Cades,
    /// XAdES signatures, `*signatures*.xml`.
    Xades,
    /// An RFC 3161 time stamp token, `*timestamp*.tst`.
    TimeStamp,
    /// An `ASiCManifest`, `ASiCManifest*.xml`.
    AsicManifest,
}

/// What rades reads in a container but would not create.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Deviation {
    /// No `mimetype` entry.
    MimetypeAbsent,
    /// `mimetype` is not the first entry in the file.
    MimetypeNotFirst,
    /// `mimetype` is compressed.
    MimetypeCompressed,
    /// The local header of `mimetype` has an extra field.
    MimetypeExtraField,
    /// `mimetype` holds neither ETSI media type.
    MimetypeValue {
        /// What it holds.
        value: String,
    },
    /// An entry name without the UTF-8 flag, read as code page 437.
    NotUtf8Name {
        /// The name as read.
        name: String,
    },
    /// An ASiC-S with a file in `META-INF/` besides its signature file.
    ExtraMetaInfFile {
        /// The file.
        name: String,
    },
    /// A signature file with a name of older specifications, such as `signatures.p7s`.
    OldName {
        /// The file.
        name: String,
    },
    /// A XAdES signature file whose root is not `asic:XAdESSignatures`.
    OtherRoot {
        /// The file.
        name: String,
        /// Its root's qualified name.
        root: String,
    },
    /// Two entry names that differ only in case.
    CaseCollision {
        /// The first in the archive.
        first: String,
        /// The second.
        second: String,
    },
    /// An ASiC-E with XAdES and no `META-INF/manifest.xml`.
    NoManifest,
}

/// A data object to put in a container: its name in the container, MIME type and bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataObject {
    name: String,
    mime_type: String,
    content: Vec<u8>,
}

impl DataObject {
    /// rades never sniffs the MIME type; the name is checked when it enters a container.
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

/// An ASiC container, read once or made here, rewritten whole by each operation.
#[derive(Debug, Clone)]
pub struct Container {
    form: Form,
    /// Every entry but `mimetype`, which is written again on each rewrite.
    entries: Vec<Entry>,
    deviations: Vec<Deviation>,
    /// The MIME type of each data object, from the caller or `manifest.xml`.
    media_types: BTreeMap<String, String>,
    /// When the `mimetype` read was written, kept on a rewrite that adds nothing.
    mimetype_time: Option<DosTime>,
}

impl Container {
    /// A new, unsigned ASiC-S holding `data_object`.
    ///
    /// # Errors
    /// [`AsicError::InvalidName`] if its name is not a plain file name: an ASiC-S keeps its data
    /// object at the root (EN 319 162-1, 4.3.3.2).
    pub fn new_s(data_object: DataObject) -> Result<Self, Error> {
        if data_object.name.contains('/') {
            return Err(AsicError::InvalidName {
                name: data_object.name,
            }
            .into());
        }
        let mut container = Self {
            form: Form::Simple,
            entries: Vec::new(),
            deviations: Vec::new(),
            media_types: BTreeMap::new(),
            mimetype_time: None,
        };
        container.insert(vec![data_object])?;
        Ok(container)
    }

    /// A new, unsigned ASiC-E holding `data_objects` and the `manifest.xml` that lists them.
    ///
    /// # Errors
    /// - [`AsicError::NoDataObjects`] if `data_objects` is empty.
    /// - [`AsicError::InvalidName`] or [`AsicError::RepeatedName`] for a bad or repeated name.
    pub fn new_e(data_objects: Vec<DataObject>) -> Result<Self, Error> {
        if data_objects.is_empty() {
            return Err(AsicError::NoDataObjects.into());
        }
        let mut container = Self {
            form: Form::Extended,
            entries: Vec::new(),
            deviations: Vec::new(),
            media_types: BTreeMap::new(),
            mimetype_time: None,
        };
        container.insert(data_objects)?;
        container.put(
            names::MANIFEST,
            manifest::new(MIMETYPE_E, container.listed_media_types()),
        );
        Ok(container)
    }

    /// The form of the container.
    #[must_use]
    pub fn form(&self) -> Form {
        self.form
    }

    /// What the container has that rades would not create, in the order found.
    #[must_use]
    pub fn deviations(&self) -> &[Deviation] {
        &self.deviations
    }

    /// The whole container as it stands: entries read are copied byte for byte, `mimetype`
    /// written again first and stored.
    ///
    /// # Errors
    /// [`ZipError::TooLarge`] if an entry would move beyond what its record can address.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        self.write(None)
    }

    fn mimetype(&self) -> &'static str {
        match self.form {
            Form::Simple => MIMETYPE_S,
            Form::Extended => MIMETYPE_E,
        }
    }

    fn write(&self, time: Option<DosTime>) -> Result<Vec<u8>, Error> {
        let mut mimetype = Entry::new(
            names::MIMETYPE,
            self.mimetype().as_bytes().to_vec(),
            Method::Stored,
        );
        mimetype.time = time.or(self.mimetype_time);
        let mut entries = vec![mimetype];
        entries.extend(self.entries.iter().cloned().map(|mut entry| {
            entry.time = entry.time.or(time);
            entry
        }));
        Ok(zip::write(&entries, DosTime::EPOCH)?)
    }

    /// Puts `content` at `name`, in place of the entry there or last.
    fn put(&mut self, name: &str, content: Vec<u8>) {
        let entry = Entry::new(name, content, Method::Deflate);
        match self.entries.iter_mut().find(|e| e.name == name) {
            Some(found) => *found = entry,
            None => self.entries.push(entry),
        }
    }

    /// Adds `data_objects` after checking their names against each other and the container.
    fn insert(&mut self, data_objects: Vec<DataObject>) -> Result<(), Error> {
        for object in &data_objects {
            names::check(&object.name)?;
        }
        for (i, object) in data_objects.iter().enumerate() {
            let taken = self.entries.iter().map(|e| e.name.as_str());
            let earlier = data_objects[..i].iter().map(|o| o.name.as_str());
            if taken
                .chain(earlier)
                .any(|n| n.to_lowercase() == object.name.to_lowercase())
            {
                return Err(AsicError::RepeatedName {
                    name: object.name.clone(),
                }
                .into());
            }
        }
        for object in data_objects {
            self.media_types
                .insert(object.name.clone(), object.mime_type);
            self.entries
                .push(Entry::new(object.name, object.content, Method::Deflate));
        }
        Ok(())
    }

    /// The data objects with a MIME type, in the order of the entries.
    fn listed_media_types(&self) -> Vec<(&str, &str)> {
        self.entries
            .iter()
            .filter_map(|e| {
                let media_type = self.media_types.get(&e.name)?;
                Some((e.name.as_str(), media_type.as_str()))
            })
            .collect()
    }

    fn entry(&self, name: &str) -> Option<&Entry> {
        self.entries.iter().find(|e| e.name == name)
    }

    fn require(&self, form: Form, operation: &'static str) -> Result<(), AsicError> {
        if self.form == form {
            Ok(())
        } else {
            Err(AsicError::WrongForm { operation })
        }
    }
}
