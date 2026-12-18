//! What a container holds: its signature files and its data objects, with what covers each.

use super::{Container, Form, NAMESPACE, SignatureKind, names};
use crate::xml::{self, DSIG};
use crate::{Error, cades, xades};

/// A file under `META-INF/` that holds signatures, a time stamp or an `ASiCManifest`.
#[derive(Debug, Clone, Copy)]
pub struct SignatureFile<'a> {
    name: &'a str,
    kind: SignatureKind,
    bytes: &'a [u8],
}

impl<'a> SignatureFile<'a> {
    /// Its name in the container.
    #[must_use]
    pub fn name(&self) -> &'a str {
        self.name
    }

    /// What it holds, by its name.
    #[must_use]
    pub fn kind(&self) -> SignatureKind {
        self.kind
    }

    /// Its bytes.
    #[must_use]
    pub fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// Its CAdES signature, decoded.
    ///
    /// # Errors
    /// Those of [`cades::decode`].
    pub fn cades(&self) -> Result<cades::DecodedSignature, Error> {
        cades::decode(self.bytes)
    }

    /// Its XAdES signatures, read.
    ///
    /// # Errors
    /// Those of [`xades::Document::open`].
    pub fn xades(&self) -> Result<xades::Document, Error> {
        xades::Document::open(self.bytes)
    }
}

/// A data object of a container and the signature files that cover it.
#[derive(Debug, Clone)]
pub struct DataObjectEntry<'a> {
    name: &'a str,
    mime_type: Option<&'a str>,
    content: &'a [u8],
    covered_by: Vec<&'a str>,
}

impl<'a> DataObjectEntry<'a> {
    /// Its name in the container.
    #[must_use]
    pub fn name(&self) -> &'a str {
        self.name
    }

    /// Its MIME type, as given or as `manifest.xml` lists it.
    #[must_use]
    pub fn mime_type(&self) -> Option<&'a str> {
        self.mime_type
    }

    /// Its bytes.
    #[must_use]
    pub fn content(&self) -> &'a [u8] {
        self.content
    }

    /// The signature files that reference it; empty if unsigned.
    #[must_use]
    pub fn covered_by(&self) -> &[&'a str] {
        &self.covered_by
    }
}

impl Container {
    /// The signature files, in archive order.
    #[must_use]
    pub fn signature_files(&self) -> Vec<SignatureFile<'_>> {
        self.entries
            .iter()
            .filter_map(|e| {
                names::kind(&e.name).map(|kind| SignatureFile {
                    name: &e.name,
                    kind,
                    bytes: &e.content,
                })
            })
            .collect()
    }

    /// The signature file named `name`.
    pub(super) fn signature_file(&self, name: &str) -> Result<SignatureFile<'_>, Error> {
        self.signature_files()
            .into_iter()
            .find(|f| f.name == name)
            .ok_or_else(|| {
                super::AsicError::UnknownSignatureFile {
                    name: name.to_owned(),
                }
                .into()
            })
    }

    /// The data objects, in archive order: every file outside `META-INF/` but `mimetype`.
    #[must_use]
    pub fn data_objects(&self) -> Vec<DataObjectEntry<'_>> {
        let coverage: Vec<(&str, Vec<String>)> = self
            .signature_files()
            .iter()
            .flat_map(|file| self.covered(file))
            .collect();
        self.entries
            .iter()
            .filter(|e| !names::is_meta_inf(&e.name) && !e.is_directory())
            .map(|e| DataObjectEntry {
                name: &e.name,
                mime_type: self.media_types.get(&e.name).map(String::as_str),
                content: &e.content,
                covered_by: coverage
                    .iter()
                    .filter(|(_, covered)| covered.contains(&e.name))
                    .map(|(file, _)| *file)
                    .collect(),
            })
            .collect()
    }

    /// The names each signature file covers, by the file that covers them.
    fn covered<'a>(&'a self, file: &SignatureFile<'a>) -> Vec<(&'a str, Vec<String>)> {
        match (file.kind, self.form) {
            (SignatureKind::Xades, _) => vec![(file.name, xades_references(file.bytes))],
            (SignatureKind::AsicManifest, _) => {
                let (signature, objects) = asic_manifest(file.bytes);
                let mut covered = vec![(file.name, objects.clone())];
                if let Some(signature) = signature.and_then(|s| self.entry(&s)) {
                    covered.push((&signature.name, objects));
                }
                covered
            }
            (_, Form::Simple) => vec![(
                file.name,
                self.data_object_names()
                    .into_iter()
                    .map(str::to_owned)
                    .collect(),
            )],
            (_, Form::Extended) => Vec::new(),
        }
    }

    pub(super) fn data_object_names(&self) -> Vec<&str> {
        self.entries
            .iter()
            .filter(|e| !names::is_meta_inf(&e.name) && !e.is_directory())
            .map(|e| e.name.as_str())
            .collect()
    }

    /// Whether a signature covers `META-INF/manifest.xml`.
    pub(super) fn manifest_signed(&self) -> bool {
        self.signature_files()
            .iter()
            .flat_map(|file| self.covered(file))
            .any(|(_, covered)| covered.iter().any(|n| n == names::MANIFEST))
    }
}

/// The entries the references of every signature in a XAdES file point at.
pub(super) fn xades_references(bytes: &[u8]) -> Vec<String> {
    let Ok(document) = xml::Document::parse(bytes) else {
        return Vec::new();
    };
    document
        .elements()
        .filter(|&e| document.is(e, DSIG, "Reference"))
        .filter(|&e| {
            document
                .parent(e)
                .is_some_and(|p| document.is(p, DSIG, "SignedInfo"))
        })
        .filter_map(|e| document.attribute(e, "URI").and_then(names::from_uri))
        .collect()
}

/// The signature file an `ASiCManifest` names and the entries it lists.
fn asic_manifest(bytes: &[u8]) -> (Option<String>, Vec<String>) {
    let Ok(document) = xml::Document::parse(bytes) else {
        return (None, Vec::new());
    };
    let uris = |local| -> Vec<String> {
        document
            .elements()
            .filter(|&e| document.is(e, NAMESPACE, local))
            .filter_map(|e| document.attribute(e, "URI").and_then(names::from_uri))
            .collect()
    };
    let signature = uris("SigReference").into_iter().next();
    (signature, uris("DataObjectReference"))
}
