//! The part and level of PDF/A that the XMP metadata of the catalog declares (ISO 19005).

#[cfg(test)]
mod tests;

use crate::pdf::{Pdf, PdfError};

const SCHEMA: &str = "http://www.aiim.org/pdfa/ns/id/";

/// The part of PDF/A that a PDF declares, and its conformance level where it has one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PdfA {
    part: u8,
    conformance: Option<char>,
}

impl PdfA {
    /// The part of the standard: 1, 2, 3 or 4.
    #[must_use]
    pub fn part(&self) -> u8 {
        self.part
    }

    /// The level as the file writes it, in upper case: `A`, `B` or `U`; part 4 has none unless it
    /// declares `E` or `F`.
    #[must_use]
    pub fn conformance(&self) -> Option<char> {
        self.conformance
    }
}

pub(super) fn read(pdf: &Pdf<'_>) -> Result<Option<PdfA>, PdfError> {
    if pdf.is_encrypted() {
        return Ok(None);
    }
    let reader = pdf.reader();
    let Some(metadata) = pdf.catalog.get("Metadata")? else {
        return Ok(None);
    };
    let data = reader.stream_data(metadata, "/Metadata")?;
    Ok(declared(&String::from_utf8_lossy(&data)))
}

fn declared(xmp: &str) -> Option<PdfA> {
    let prefix = prefix(xmp)?;
    let part = value(xmp, &prefix, "part")?.parse().ok()?;
    let conformance = value(xmp, &prefix, "conformance").and_then(|text| {
        let mut letters = text.chars();
        let letter = letters.next()?;
        letters
            .next()
            .is_none()
            .then(|| letter.to_ascii_uppercase())
    });
    Some(PdfA { part, conformance })
}

/// The prefix that the file binds to the PDF/A identification schema.
fn prefix(xmp: &str) -> Option<String> {
    let mut rest = xmp;
    while let Some(at) = rest.find("xmlns:") {
        rest = &rest[at + "xmlns:".len()..];
        let Some((name, after)) = rest.split_once('=') else {
            break;
        };
        let after = after.trim_start();
        let quote = after.chars().next().filter(|c| matches!(c, '"' | '\''));
        if let Some(quote) = quote {
            let uri = after[1..].split(quote).next();
            if uri == Some(SCHEMA) && !name.contains(char::is_whitespace) {
                return Some(name.to_owned());
            }
        }
    }
    None
}

/// What `prefix:name` holds, as an element or as an attribute.
fn value(xmp: &str, prefix: &str, name: &str) -> Option<String> {
    let element = format!("<{prefix}:{name}>");
    if let Some((_, after)) = xmp.split_once(&element) {
        return Some(after.split('<').next()?.trim().to_owned());
    }
    let mut rest = xmp;
    let attribute = format!("{prefix}:{name}");
    while let Some((before, after)) = rest.split_once(&attribute) {
        rest = after;
        let boundary = before.chars().next_back();
        if !boundary.is_some_and(char::is_whitespace) {
            continue;
        }
        let after = after.trim_start().strip_prefix('=')?.trim_start();
        let quote = after.chars().next().filter(|c| matches!(c, '"' | '\''))?;
        return Some(after[1..].split(quote).next()?.trim().to_owned());
    }
    None
}
