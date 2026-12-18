//! Opening a container of any form, with what it has that rades would not create.

use super::{
    AsicError, Container, Deviation, Form, MIMETYPE_E, MIMETYPE_S, NAMESPACE, SignatureKind,
    manifest, names,
};
use crate::zip::{self, Entry, Method};
use crate::{Error, xml};

const OPENDOCUMENT: &str = "application/vnd.oasis.opendocument.";

impl Container {
    /// Reads a whole container, ASiC-S or ASiC-E, signed or not, made by rades or not.
    ///
    /// Reading checks the ZIP and the names, not the signatures; what rades reads but would not
    /// create is in [`Container::deviations`].
    ///
    /// # Errors
    /// - [`Error::Zip`] for an archive rades does not read.
    /// - [`AsicError::OpenDocument`] for an `OpenDocument` file.
    pub fn open(bytes: &[u8]) -> Result<Self, Error> {
        let mut entries = zip::read(bytes)?;
        let mut deviations = Vec::new();
        let mimetype = entries
            .iter()
            .position(|e| e.name == names::MIMETYPE)
            .map(|i| entries.remove(i));
        if mimetype.is_none() {
            deviations.push(Deviation::MimetypeAbsent);
        }
        let value = mimetype
            .as_ref()
            .map(|m| mimetype_deviations(m, &mut deviations));
        if value
            .as_deref()
            .is_some_and(|v| v.starts_with(OPENDOCUMENT))
        {
            return Err(AsicError::OpenDocument.into());
        }
        let form = match value.as_deref() {
            Some(MIMETYPE_S) => Form::Simple,
            Some(MIMETYPE_E) => Form::Extended,
            other => {
                if let Some(value) = other {
                    deviations.push(Deviation::MimetypeValue {
                        value: value.to_owned(),
                    });
                }
                infer(&entries)
            }
        };
        let media_types = entries
            .iter()
            .find(|e| e.name == names::MANIFEST)
            .map(|e| manifest::media_types(&e.content))
            .unwrap_or_default();
        let mut container = Self {
            form,
            entries,
            deviations,
            media_types,
            mimetype_time: mimetype.as_ref().and_then(zip::Entry::written_at),
        };
        container.find_deviations();
        Ok(container)
    }

    fn find_deviations(&mut self) {
        let mut found = Vec::new();
        for entry in self.entries.iter().filter(|e| !e.utf8) {
            found.push(Deviation::NotUtf8Name {
                name: entry.name.clone(),
            });
        }
        for (i, first) in self.entries.iter().enumerate() {
            for second in &self.entries[i + 1..] {
                if first.name.to_lowercase() == second.name.to_lowercase() {
                    found.push(Deviation::CaseCollision {
                        first: first.name.clone(),
                        second: second.name.clone(),
                    });
                }
            }
        }
        let files = self.signature_files();
        if self.form == Form::Simple {
            let signature = files.first().map(super::SignatureFile::name);
            for entry in &self.entries {
                let extra = names::is_meta_inf(&entry.name)
                    && !entry.is_directory()
                    && Some(entry.name.as_str()) != signature;
                if extra {
                    found.push(Deviation::ExtraMetaInfFile {
                        name: entry.name.clone(),
                    });
                }
            }
            if let Some(name) = signature.filter(|&n| n != names::CADES_S && n != names::XADES_S) {
                found.push(Deviation::OldName {
                    name: name.to_owned(),
                });
            }
        }
        for file in files.iter().filter(|f| f.kind() == SignatureKind::Xades) {
            let root = xml::Document::parse(file.bytes()).ok().and_then(|d| {
                let element = d.element(d.root())?;
                let asic = element.local == "XAdESSignatures"
                    && element.namespace.as_deref() == Some(NAMESPACE);
                (!asic).then(|| element.qname())
            });
            if let Some(root) = root {
                found.push(Deviation::OtherRoot {
                    name: file.name().to_owned(),
                    root,
                });
            }
        }
        let xades = files.iter().any(|f| f.kind() == SignatureKind::Xades);
        if self.form == Form::Extended && xades && self.entry(names::MANIFEST).is_none() {
            found.push(Deviation::NoManifest);
        }
        self.deviations.extend(found);
    }
}

/// The value of `mimetype`, after noting how it was stored.
fn mimetype_deviations(mimetype: &Entry, deviations: &mut Vec<Deviation>) -> String {
    if mimetype.raw.as_ref().is_some_and(|r| r.offset != 0) {
        deviations.push(Deviation::MimetypeNotFirst);
    }
    if mimetype.method != Method::Stored {
        deviations.push(Deviation::MimetypeCompressed);
    }
    if mimetype.local_extra {
        deviations.push(Deviation::MimetypeExtraField);
    }
    String::from_utf8_lossy(&mimetype.content).trim().to_owned()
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
