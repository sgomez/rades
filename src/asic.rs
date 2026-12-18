//! ASiC containers (EN 319 162-1), ASiC-S and ASiC-E, read whole from memory.
//!
//! Opening a container checks its ZIP and its names, never its signatures: that it opens says
//! nothing about whether any signature in it is valid.

mod error;
mod list;
mod manifest;
mod names;
mod open;

pub use crate::zip::ZipError;
pub use error::AsicError;
pub use list::{DataObjectEntry, SignatureFile};

use std::collections::BTreeMap;

use crate::zip::Entry;

/// The two containers of EN 319 162-1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Form {
    /// ASiC-S: one data object and one signature file.
    Simple,
    /// ASiC-E: data objects and signature files that each cover some of them.
    Extended,
}

/// What a signature file holds, by its name.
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

/// An ASiC container, read once.
#[derive(Debug, Clone)]
pub struct Container {
    form: Form,
    /// Every entry but `mimetype`, in central directory order.
    entries: Vec<Entry>,
    /// The MIME type of each data object `manifest.xml` lists.
    media_types: BTreeMap<String, String>,
}

impl Container {
    /// The form of the container.
    #[must_use]
    pub fn form(&self) -> Form {
        self.form
    }

    fn entry(&self, name: &str) -> Option<&Entry> {
        self.entries.iter().find(|e| e.name == name)
    }
}
