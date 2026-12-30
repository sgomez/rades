//! An `ASiCManifest` (EN 319 162-1, A.4), read once for what it lists and what it signs.

#[cfg(test)]
mod tests;

use std::collections::HashSet;

use base64ct::{Base64, Encoding as _};

use super::list::NAMESPACE;
use super::{Container, names};
use crate::xml::{self, DSIG, NodeId};
use crate::zip::Entry;

/// What an `ASiCManifest` gives, conformant or not.
#[derive(Debug, Default)]
pub(super) struct AsicManifest {
    /// The URI of the `SigReference`, as written.
    pub(super) signature: Option<String>,
    /// Each `DataObjectReference` with a URI, in order.
    pub(super) objects: Vec<ObjectReference>,
    /// Whether it has all A.4 asks for and lists no file twice; extensions, `MimeType` and
    /// `Rootfile` are not looked at.
    pub(super) conforms: bool,
}

/// A `DataObjectReference`.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct ObjectReference {
    /// As written.
    pub(super) uri: String,
    /// The `Algorithm` of its only `ds:DigestMethod`.
    pub(super) algorithm: Option<String>,
    /// Its only `ds:DigestValue`, decoded.
    pub(super) digest: Option<Vec<u8>>,
}

impl Container {
    /// Every file a reference can point at.
    pub(super) fn files(&self) -> impl Iterator<Item = &Entry> {
        let entries = self.mimetype.iter().chain(&self.entries);
        entries.filter(|e| !e.is_directory())
    }

    /// The name and bytes of the file a reference of an `ASiCManifest` points at (A.6).
    pub(super) fn referenced(&self, uri: &str) -> Option<(&str, &[u8])> {
        let name = names::from_uri(uri)?;
        let entry = self.files().find(|e| e.name == name)?;
        Some((&entry.name, &entry.content))
    }
}

impl AsicManifest {
    /// Reads what it can: only the children of the root, whatever the root is.
    pub(super) fn read(bytes: &[u8]) -> Self {
        let Ok(document) = xml::Document::parse(bytes) else {
            return Self::default();
        };
        let root = document.root();
        let named = |local| {
            let children = document.children_named(root, NAMESPACE, local);
            children.map(|e| (e, document.attribute(e, "URI")))
        };
        let signatures: Vec<_> = named("SigReference").map(|(_, uri)| uri).collect();
        let references: Vec<_> = named("DataObjectReference").collect();
        let objects: Vec<_> = references
            .iter()
            .filter_map(|&(e, uri)| Some(ObjectReference::read(&document, e, uri?)))
            .collect();
        let conforms = document.is(root, NAMESPACE, "ASiCManifest")
            && matches!(signatures[..], [Some(_)])
            && !objects.is_empty()
            && objects.len() == references.len()
            && objects
                .iter()
                .all(|o| o.algorithm.is_some() && o.digest.is_some())
            && !lists_a_file_twice(&objects);
        Self {
            signature: signatures.into_iter().flatten().next().map(str::to_owned),
            objects,
            conforms,
        }
    }
}

impl ObjectReference {
    fn read(document: &xml::Document, element: NodeId, uri: &str) -> Self {
        let only = |local| {
            let mut children = document.children_named(element, DSIG, local);
            children.next().filter(|_| children.next().is_none())
        };
        let method = only("DigestMethod");
        let value = only("DigestValue");
        Self {
            uri: uri.to_owned(),
            algorithm: method
                .and_then(|m| document.attribute(m, "Algorithm"))
                .map(str::to_owned),
            digest: value.and_then(|v| base64(&document.text_content(v))),
        }
    }
}

/// Whether two URIs, however written, are of the same file, in the container or not.
fn lists_a_file_twice(objects: &[ObjectReference]) -> bool {
    let mut listed = HashSet::new();
    let mut files = objects
        .iter()
        .map(|o| names::from_uri(&o.uri).ok_or(&o.uri));
    !files.all(|file| listed.insert(file))
}

/// Base64 with any white space in it.
fn base64(text: &str) -> Option<Vec<u8>> {
    let compact: String = text.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    Base64::decode_vec(&compact).ok()
}
