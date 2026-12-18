//! Entry names: what a data object may be called, and what a signature file is.

use std::fmt::Write as _;

use super::{AsicError, SignatureKind};

pub(super) const META_INF: &str = "META-INF/";
pub(super) const MIMETYPE: &str = "mimetype";
pub(super) const MANIFEST: &str = "META-INF/manifest.xml";
pub(super) const CADES_S: &str = "META-INF/signature.p7s";
pub(super) const XADES_S: &str = "META-INF/signatures.xml";

/// Refuses a data object name that is not a plain relative path outside `META-INF/`.
pub(super) fn check(name: &str) -> Result<(), AsicError> {
    let invalid = name.is_empty()
        || name.starts_with('/')
        || name.split('/').any(|s| s.is_empty() || s == "..")
        || is_meta_inf(name)
        || name == MIMETYPE;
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

/// What the file at `name` is, if a signature file.
pub(super) fn kind(name: &str) -> Option<SignatureKind> {
    if !is_meta_inf(name) {
        return None;
    }
    let file = name[META_INF.len()..].to_lowercase();
    if file.contains('/') {
        return None;
    }
    let (stem, extension) = file.rsplit_once('.')?;
    match extension {
        "xml" if stem.starts_with("asicmanifest") => Some(SignatureKind::AsicManifest),
        "xml" if stem.contains("signatures") => Some(SignatureKind::Xades),
        "p7s" if stem.contains("signature") => Some(SignatureKind::Cades),
        "tst" if stem.contains("timestamp") => Some(SignatureKind::TimeStamp),
        _ => None,
    }
}

/// A name as a relative URI reference (RFC 3986): all but unreserved characters and `/`
/// percent-encoded.
pub(super) fn to_uri(name: &str) -> String {
    name.bytes().fold(String::new(), |mut uri, b| {
        if b.is_ascii_alphanumeric() || b"-._~/".contains(&b) {
            uri.push(char::from(b));
        } else {
            let _ = write!(uri, "%{b:02X}");
        }
        uri
    })
}

/// The entry name a reference inside the container points at, if any.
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

/// The first `META-INF/signatures<n>.xml` none of `taken` has, compared case-insensitively.
pub(super) fn next_xades<'a>(taken: impl Iterator<Item = &'a str>) -> String {
    let taken: Vec<String> = taken.map(str::to_lowercase).collect();
    let free = |name: &String| !taken.contains(&name.to_lowercase());
    std::iter::once(XADES_S.to_owned())
        .chain((1..=taken.len()).map(|n| format!("{META_INF}signatures{n}.xml")))
        .find(free)
        .expect("one of more names than are taken is free")
}
