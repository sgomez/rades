//! Opening a container of any form.

use super::asic_manifest::AsicManifest;
use super::list::NAMESPACE;
use super::{AsicError, Container, Deviation, Form, SignatureFile, SignatureKind, manifest, names};
use crate::zip::{self, Entry};
use crate::{Error, xml};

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
        let zip::Archive {
            mut entries,
            comment,
        } = zip::read(bytes)?;
        let mimetype = entries
            .iter()
            .position(|e| e.name == names::MIMETYPE)
            .map(|i| entries.remove(i));
        let mut deviations = Vec::new();
        let value = mimetype
            .as_ref()
            .map(|m| mimetype_deviations(m, &mut deviations));
        if value.is_none() {
            deviations.push(Deviation::MimetypeAbsent);
        }
        let form = match value.as_deref() {
            Some(MIMETYPE_S) => Form::Simple,
            Some(MIMETYPE_E) => Form::Extended,
            Some(value) if value.starts_with(OPENDOCUMENT) => {
                return Err(AsicError::OpenDocument.into());
            }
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
            mimetype,
            media_types,
            deviations,
            comment,
        };
        container.find_deviations();
        Ok(container)
    }

    fn find_deviations(&mut self) {
        let mut found: Vec<Deviation> = self
            .entries
            .iter()
            .filter(|e| e.not_utf8)
            .map(|e| Deviation::NotUtf8Name {
                name: e.name.clone(),
            })
            .collect();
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
        let signature = files.first().map(SignatureFile::name);
        for entry in &self.entries {
            if names::kind_in_subfolder(&entry.name).is_some() {
                found.push(Deviation::SignatureInSubfolder {
                    name: entry.name.clone(),
                });
            } else if self.form == Form::Simple
                && names::is_meta_inf(&entry.name)
                && !entry.is_directory()
                && Some(entry.name.as_str()) != signature
            {
                found.push(Deviation::ExtraMetaInfFile {
                    name: entry.name.clone(),
                });
            }
        }
        if self.form == Form::Simple {
            if files
                .iter()
                .all(|f| f.kind() == SignatureKind::AsicManifest)
            {
                found.push(Deviation::NoSignatureFile);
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
        if self.form == Form::Extended {
            self.extended_deviations(&files, &mut found);
        }
        self.deviations.extend(found);
    }

    /// The deviations only an ASiC-E can have.
    fn extended_deviations(&self, files: &[SignatureFile<'_>], found: &mut Vec<Deviation>) {
        let manifests = files
            .iter()
            .filter(|f| f.kind() == SignatureKind::AsicManifest);
        for manifest in manifests {
            let signature = AsicManifest::read(manifest.bytes())
                .signature
                .and_then(|uri| {
                    self.referenced(&uri)
                        .and_then(|(name, _)| names::kind(name))
                });
            if !matches!(
                signature,
                Some(SignatureKind::Cades | SignatureKind::TimeStamp)
            ) {
                found.push(Deviation::ManifestWithoutSignature {
                    name: manifest.name().to_owned(),
                });
            }
        }
        if self.data_object_entries().next().is_none() {
            found.push(Deviation::NoDataObject);
        }
    }
}

/// The value of `mimetype`, after noting how it was stored.
fn mimetype_deviations(mimetype: &Entry, deviations: &mut Vec<Deviation>) -> String {
    if mimetype.offset != 0 {
        deviations.push(Deviation::MimetypeNotFirst);
    }
    if mimetype.compressed {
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
