//! Opening a container of any form.

use super::{AsicError, Container, Form, SignatureKind, manifest, names};
use crate::Error;
use crate::zip::{self, Entry};

pub(super) const MIMETYPE_S: &str = "application/vnd.etsi.asic-s+zip";
pub(super) const MIMETYPE_E: &str = "application/vnd.etsi.asic-e+zip";
const OPENDOCUMENT: &str = "application/vnd.oasis.opendocument.";

impl Container {
    /// Reads a whole container, ASiC-S or ASiC-E, signed or not, made by rades or not.
    ///
    /// `mimetype` may be late, compressed or absent; without an ETSI media type in it, the form
    /// is that of the entries. Opening checks the ZIP and the names, never the signatures.
    ///
    /// # Errors
    /// - [`Error::Zip`] for an archive rades does not read, hostile or damaged.
    /// - [`AsicError::OpenDocument`] for an `OpenDocument` file.
    pub fn open(bytes: &[u8]) -> Result<Self, Error> {
        let mut entries = zip::read(bytes)?;
        let mimetype = entries
            .iter()
            .position(|e| e.name == names::MIMETYPE)
            .map(|i| entries.remove(i));
        let value = mimetype
            .as_ref()
            .map(|m| String::from_utf8_lossy(&m.content).trim().to_owned());
        let form = match value.as_deref() {
            Some(MIMETYPE_S) => Form::Simple,
            Some(MIMETYPE_E) => Form::Extended,
            Some(value) if value.starts_with(OPENDOCUMENT) => {
                return Err(AsicError::OpenDocument.into());
            }
            _ => infer(&entries),
        };
        let media_types = entries
            .iter()
            .find(|e| e.name == names::MANIFEST)
            .map(|e| manifest::media_types(&e.content))
            .unwrap_or_default();
        Ok(Self {
            form,
            entries,
            media_types,
        })
    }
}

/// The form of a container whose `mimetype` does not say.
fn infer(entries: &[Entry]) -> Form {
    let objects = entries
        .iter()
        .filter(|e| !names::is_meta_inf(&e.name) && !e.is_directory())
        .count();
    let extended = objects != 1
        || entries.iter().any(|e| {
            e.name.eq_ignore_ascii_case(names::MANIFEST)
                || names::kind(&e.name) == Some(SignatureKind::AsicManifest)
        });
    if extended {
        Form::Extended
    } else {
        Form::Simple
    }
}
