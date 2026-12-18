//! `META-INF/manifest.xml` of an ASiC-E (`OpenDocument` 1.2 part 3, section 4), always unsigned.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use crate::Error;
use crate::xml;

const NAMESPACE: &str = "urn:oasis:names:tc:opendocument:xmlns:manifest:1.0";

fn escape(value: &str) -> String {
    value.chars().fold(String::new(), |mut out, c| {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '"' => out.push_str("&quot;"),
            '\t' => out.push_str("&#x9;"),
            '\n' => out.push_str("&#xA;"),
            '\r' => out.push_str("&#xD;"),
            c => out.push(c),
        }
        out
    })
}

fn file_entry(prefix: &str, path: &str, media_type: &str) -> String {
    let p = if prefix.is_empty() {
        String::new()
    } else {
        format!("{prefix}:")
    };
    format!(
        "<{p}file-entry {p}full-path=\"{}\" {p}media-type=\"{}\"/>\n",
        escape(path),
        escape(media_type)
    )
}

/// A manifest with the package entry and one entry per data object, in the order given.
pub(super) fn new<'a>(
    mimetype: &str,
    media_types: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> Vec<u8> {
    let mut out = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <manifest:manifest xmlns:manifest=\"{NAMESPACE}\" manifest:version=\"1.2\">\n{}",
        file_entry("manifest", "/", mimetype)
    );
    for (path, media_type) in media_types {
        out.push_str(&file_entry("manifest", path, media_type));
    }
    out.push_str("</manifest:manifest>\n");
    out.into_bytes()
}

/// The media type of each `full-path` but `/`.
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

/// A foreign manifest with an entry for each of `added`, its bytes otherwise kept.
pub(super) fn with_entries(bytes: &[u8], added: &[(&str, &str)]) -> Result<Vec<u8>, Error> {
    let document = xml::Document::parse(bytes)?;
    let root = document.element(document.root()).expect("an element");
    let mut fragment = String::new();
    for (path, media_type) in added {
        let _ = write!(fragment, "{}", file_entry(&root.prefix, path, media_type));
    }
    Ok(document.last_child_of_root().with(&fragment))
}
