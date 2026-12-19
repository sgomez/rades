//! `META-INF/manifest.xml` of an ASiC-E (`OpenDocument` 1.2 part 3, section 4), always unsigned.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use super::open::MIMETYPE_E;
use crate::xades::escape;
use crate::xml;

const NAMESPACE: &str = "urn:oasis:names:tc:opendocument:xmlns:manifest:1.0";

/// A manifest listing `/` and each data object with its media type, in the order given.
pub(super) fn new<'a>(media_types: impl IntoIterator<Item = (&'a str, &'a str)>) -> Vec<u8> {
    let mut out = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><manifest:manifest xmlns:manifest=\"{NAMESPACE}\" \
         manifest:version=\"1.2\">"
    );
    for (path, media_type) in std::iter::once(("/", MIMETYPE_E)).chain(media_types) {
        let _ = write!(
            out,
            "<manifest:file-entry manifest:full-path=\"{}\" manifest:media-type=\"{}\"/>",
            escape(path, true),
            escape(media_type, true)
        );
    }
    out.push_str("</manifest:manifest>");
    out.into_bytes()
}

/// The media type of each `full-path` but `/`; none if the manifest cannot be read.
pub(super) fn media_types(bytes: &[u8]) -> BTreeMap<String, String> {
    entries(bytes).into_iter().collect()
}

/// The `full-path` and media type of each file entry but `/`, in the manifest's order.
pub(super) fn entries(bytes: &[u8]) -> Vec<(String, String)> {
    let Ok(document) = xml::Document::parse(bytes) else {
        return Vec::new();
    };
    document
        .elements()
        .filter(|&e| document.is(e, NAMESPACE, "file-entry"))
        .filter_map(|e| {
            let element = document.element(e)?;
            let path = element.attribute(Some(NAMESPACE), "full-path")?;
            let media_type = element.attribute(Some(NAMESPACE), "media-type")?;
            (path != "/").then(|| (path.to_owned(), media_type.to_owned()))
        })
        .collect()
}
