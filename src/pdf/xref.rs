//! Cross-reference tables and trailers (ISO 32000-1, sections 7.5.4 and 7.5.5).

use std::collections::{BTreeMap, HashSet};

use super::PdfError;
use super::budget::Budget;
use super::object::{Dict, Object};
use super::parser::{Parser, is_blank};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Entry {
    Free,
    At { offset: usize, generation: u16 },
}

pub(super) type Entries = BTreeMap<u32, Entry>;

/// The highest object number (ISO 32000-1, annex C).
pub(super) const MAX_OBJECT: u64 = 8_388_607;

/// The newest entry of each object and the newest trailer, from the section at `start` back.
pub(super) fn read(bytes: &[u8], start: u64) -> Result<(Entries, Dict), PdfError> {
    let budget = Budget::default();
    let mut seen = HashSet::from([start]);
    let (mut entries, newest) = read_section(bytes, start, &budget)?;
    let mut next = previous(&newest)?;
    while let Some(offset) = next {
        if !seen.insert(offset) {
            return Err(PdfError::XrefLoop { offset });
        }
        let (older, trailer) = read_section(bytes, offset, &budget)?;
        for (number, entry) in older {
            entries.entry(number).or_insert(entry);
        }
        next = previous(&trailer)?;
    }
    check_size(&newest)?;
    Ok((entries, newest))
}

fn previous(trailer: &Dict) -> Result<Option<u64>, PdfError> {
    let offset = match trailer.get("Prev")? {
        None => return Ok(None),
        Some(Object::Int(offset)) => u64::try_from(*offset).ok(),
        Some(_) => None,
    };
    offset.map(Some).ok_or(PdfError::InvalidEntry("/Prev"))
}

/// An object that `/Size` leaves out is still read, as other readers do, so that it is not lost.
fn check_size(trailer: &Dict) -> Result<(), PdfError> {
    match trailer.get("Size")? {
        None => Err(PdfError::MissingEntry("/Size")),
        Some(Object::Int(_)) => Ok(()),
        Some(_) => Err(PdfError::InvalidEntry("/Size")),
    }
}

/// The offset after the last `startxref`.
pub(super) fn start(bytes: &[u8]) -> Result<u64, PdfError> {
    let end = trim(bytes);
    let end = end.strip_suffix(b"%%EOF").ok_or(PdfError::NoEndOfFile)?;
    let end = trim(end);
    let digits = end.iter().rev().take_while(|b| b.is_ascii_digit()).count();
    let (before, offset) = end.split_at(end.len() - digits);
    if !trim(before).ends_with(b"startxref") {
        return Err(PdfError::NoStartXref);
    }
    let offset = Parser::new(offset, 0).unsigned();
    offset.map_err(|_| PdfError::NoStartXref)
}

fn trim(bytes: &[u8]) -> &[u8] {
    let blanks = bytes.iter().rev().take_while(|b| is_blank(**b)).count();
    &bytes[..bytes.len() - blanks]
}

fn read_section(bytes: &[u8], offset: u64, budget: &Budget) -> Result<(Entries, Dict), PdfError> {
    let missing = PdfError::NoXrefSection { offset };
    let at = usize::try_from(offset).map_err(|_| missing.clone())?;
    let mut parser = Parser::new(bytes, at);
    parser.skip_blanks();
    if !parser.eat("xref") {
        return Err(stream_error(&mut parser).unwrap_or(missing));
    }
    let mut entries = Entries::new();
    loop {
        parser.skip_blanks();
        if parser.eat("trailer") {
            break;
        }
        read_subsection(&mut parser, &mut entries)?;
    }
    let start = parser.pos;
    let Object::Dict(trailer) = parser.object()? else {
        return Err(PdfError::InvalidEntry("trailer"));
    };
    budget.spend(parser.pos - start)?;
    if trailer.get("Encrypt")?.is_some() {
        return Err(PdfError::Encrypted);
    }
    if trailer.get("XRefStm")?.is_some() {
        return Err(PdfError::UnsupportedXrefStream);
    }
    Ok((entries, trailer))
}

/// Why a cross-reference stream cannot be read, if there is one.
fn stream_error(parser: &mut Parser<'_>) -> Option<PdfError> {
    parser.header().ok()?;
    let Ok(Object::Dict(dict)) = parser.object() else {
        return None;
    };
    match dict.get("Type") {
        Ok(Some(Object::Name(kind))) if kind == b"XRef" => {}
        _ => return None,
    }
    Some(match dict.get("Encrypt") {
        Ok(None) => PdfError::UnsupportedXrefStream,
        Ok(Some(_)) => PdfError::Encrypted,
        Err(repeated) => repeated,
    })
}

fn read_subsection(parser: &mut Parser<'_>, entries: &mut Entries) -> Result<(), PdfError> {
    let first = parser.unsigned()?;
    parser.skip_blanks();
    let count = parser.unsigned()?;
    let end = first.saturating_add(count);
    if end > MAX_OBJECT + 1 {
        return Err(PdfError::Limit("the number of objects"));
    }
    for number in first..end {
        let number = u32::try_from(number).map_err(|_| PdfError::Limit("the number of objects"))?;
        parser.skip_blanks();
        if entries.insert(number, read_entry(parser)?).is_some() {
            return Err(PdfError::InvalidEntry("cross-reference table"));
        }
    }
    Ok(())
}

fn read_entry(parser: &mut Parser<'_>) -> Result<Entry, PdfError> {
    let error = parser.expected("a cross-reference entry");
    let offset = parser.unsigned()?;
    parser.skip_blanks();
    let generation = parser.unsigned()?;
    parser.skip_blanks();
    if parser.eat("f") {
        return Ok(Entry::Free);
    }
    parser.keyword("n")?;
    match (usize::try_from(offset), u16::try_from(generation)) {
        (Ok(offset), Ok(generation)) => Ok(Entry::At { offset, generation }),
        _ => Err(error),
    }
}
