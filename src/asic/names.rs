//! Entry names: what a data object may be called, which are data objects, and what a signature
//! file is.

#[cfg(test)]
mod tests;

use std::fmt::Write as _;

use super::{AsicError, SignatureKind};
use crate::zip;

pub(super) const META_INF: &str = "META-INF/";
pub(super) const MIMETYPE: &str = "mimetype";
pub(super) const MANIFEST: &str = "META-INF/manifest.xml";
pub(super) const CADES_S: &str = "META-INF/signature.p7s";
pub(super) const XADES_S: &str = "META-INF/signatures.xml";

/// The first `META-INF/signatures<n>.xml` none of `taken` is, compared case-insensitively.
pub(super) fn next_xades<'a>(taken: impl Iterator<Item = &'a str>) -> String {
    let taken: Vec<String> = taken.map(str::to_lowercase).collect();
    (1..=taken.len() + 1)
        .map(|n| format!("{META_INF}signatures{n}.xml"))
        .find(|name| !taken.contains(&name.to_lowercase()))
        .unwrap_or_default()
}

/// Refuses a data object name that is not a plain relative path outside `META-INF/`, compared
/// case-insensitively.
pub(super) fn check(name: &str) -> Result<(), AsicError> {
    let invalid = name.is_empty()
        || zip::escapes(name)
        || name.split('/').any(str::is_empty)
        || is_meta_inf(name)
        || name.eq_ignore_ascii_case(META_INF.trim_end_matches('/'))
        || name.eq_ignore_ascii_case(MIMETYPE);
    if invalid {
        return Err(AsicError::InvalidName {
            name: name.to_owned(),
        });
    }
    Ok(())
}

pub(super) fn is_meta_inf(name: &str) -> bool {
    name.get(..META_INF.len())
        .is_some_and(|start| start.eq_ignore_ascii_case(META_INF))
}

/// What the file at `name` is, if a signature file (EN 319 162-1, 4.4.1 and A.2).
pub(super) fn kind(name: &str) -> Option<SignatureKind> {
    if !is_meta_inf(name) {
        return None;
    }
    let file = name[META_INF.len()..].to_lowercase();
    if file.contains('/') {
        return None;
    }
    file_kind(&file)
}

/// Whether the file at `name` is an `ASiCArchiveManifest` (EN 319 162-1, A.7), which is no
/// signature file.
pub(super) fn is_archive_manifest(name: &str) -> bool {
    let file = name.get(META_INF.len()..).filter(|_| is_meta_inf(name));
    file.map(str::to_lowercase).is_some_and(|file| {
        let xml = file
            .rsplit_once('.')
            .filter(|(_, extension)| *extension == "xml");
        !file.contains('/') && xml.is_some_and(|(stem, _)| stem.starts_with("asicarchivemanifest"))
    })
}

/// What a lowercase file name alone says it is.
fn file_kind(file: &str) -> Option<SignatureKind> {
    let (stem, extension) = file.rsplit_once('.')?;
    match extension {
        "xml" if stem.starts_with("asicmanifest") => Some(SignatureKind::AsicManifest),
        "xml" if stem.contains("signatures") => Some(SignatureKind::Xades),
        "p7s" if stem.contains("signature") => Some(SignatureKind::Cades),
        "tst" if stem.contains("timestamp") => Some(SignatureKind::TimeStamp),
        _ => None,
    }
}

/// What the file at `name` would be if it were not in a subfolder of `META-INF/`.
pub(super) fn kind_in_subfolder(name: &str) -> Option<SignatureKind> {
    if !is_meta_inf(name) {
        return None;
    }
    let (_, file) = name[META_INF.len()..].rsplit_once('/')?;
    file_kind(&file.to_lowercase())
}

/// The relative URI reference (RFC 3986) to the entry `name`: every octet of its UTF-8 but the
/// unreserved characters and `/` percent-encoded.
pub(super) fn to_uri(name: &str) -> String {
    let mut uri = String::with_capacity(name.len());
    for &b in name.as_bytes() {
        if b.is_ascii_alphanumeric() || b"-._~/".contains(&b) {
            uri.push(char::from(b));
        } else {
            let _ = write!(uri, "%{b:02X}");
        }
    }
    uri
}

/// The entry name a relative URI reference (RFC 3986) inside the container points at, if any.
pub(super) fn from_uri(uri: &str) -> Option<String> {
    if uri.is_empty() || uri.starts_with('#') || uri.contains(':') {
        return None;
    }
    let mut bytes = Vec::new();
    let mut rest = uri.as_bytes();
    while let Some((&b, tail)) = rest.split_first() {
        if b == b'%' {
            let hex = std::str::from_utf8(tail.get(..2)?).ok()?;
            bytes.push(u8::from_str_radix(hex, 16).ok()?);
            rest = &tail[2..];
        } else {
            bytes.push(b);
            rest = tail;
        }
    }
    let name = String::from_utf8(bytes).ok()?;
    Some(name.strip_prefix('/').unwrap_or(&name).to_owned())
}
