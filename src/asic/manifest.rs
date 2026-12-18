//! `META-INF/manifest.xml` of an ASiC-E (`OpenDocument` 1.2 part 3, section 4).

use std::collections::BTreeMap;

use crate::xml;

const NAMESPACE: &str = "urn:oasis:names:tc:opendocument:xmlns:manifest:1.0";

/// The media type of each `full-path` but `/`; none if the manifest cannot be read.
pub(super) fn media_types(bytes: &[u8]) -> BTreeMap<String, String> {
    let Ok(document) = xml::Document::parse(bytes) else {
        return BTreeMap::new();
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
