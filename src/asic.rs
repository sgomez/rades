//! ASiC containers (EN 319 162-1), ASiC-S and ASiC-E, read whole from memory.
//!
//! Opening a container checks its ZIP and its names, never its signatures: that it opens says
//! nothing about whether any signature in it is valid. Completing a signature and adding a
//! signature time stamp write the whole container again, never appending: `mimetype` first and
//! stored with the ETSI media type, the signature file they change deflated anew, and every other
//! entry and the archive comment copied byte for byte. An ASiC-S is conventionally saved as
//! `.asics`, an ASiC-E as `.asice`.

mod add;
mod asic_manifest;
mod co_sign;
mod covered;
mod create;
mod error;
mod list;
mod manifest;
mod names;
mod open;
mod sign;
#[cfg(test)]
mod tests;
mod time_stamp;
mod validate;

pub use crate::zip::ZipError;
pub use create::DataObject;
pub use error::AsicError;
pub use list::{DataObjectEntry, SignatureFile};
pub use sign::{PendingSignature, Target};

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
    /// An entry name without the UTF-8 flag and with a byte at or above 0x80, read as code page 437.
    NotUtf8Name {
        /// The name as read.
        name: String,
    },
    /// An ASiC-S with a file in `META-INF/` besides its signature file.
    ExtraMetaInfFile {
        /// The file.
        name: String,
    },
    /// A signature file in a subfolder of `META-INF/`.
    SignatureInSubfolder {
        /// The file.
        name: String,
    },
    /// The signature file of an ASiC-S with a name other than `signature.p7s` or `signatures.xml`.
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
    /// An ASiC-S with no signature file.
    NoSignatureFile,
    /// An `ASiCManifest` of an ASiC-E whose `SigReference` cannot be read, or names no CAdES or
    /// time stamp file.
    ManifestWithoutSignature {
        /// The manifest.
        name: String,
    },
    /// An ASiC-E with no data object outside `META-INF/`.
    NoDataObject,
}

/// An ASiC container, read once or made here.
#[derive(Debug, Clone)]
pub struct Container {
    form: Form,
    /// Every entry but `mimetype`, in central directory order.
    entries: Vec<Entry>,
    /// `mimetype` as read, which a manifest may list.
    mimetype: Option<Entry>,
    /// The MIME type of each data object `manifest.xml` lists.
    media_types: BTreeMap<String, String>,
    deviations: Vec<Deviation>,
    /// The archive comment, kept on rewrite.
    comment: Vec<u8>,
}

impl Container {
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

    fn entry(&self, name: &str) -> Option<&Entry> {
        self.entries.iter().find(|e| e.name == name)
    }
}
