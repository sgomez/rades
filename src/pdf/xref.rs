//! Cross-reference tables, streams and trailers (ISO 32000-1, sections 7.5.4, 7.5.5 and 7.5.8).

use std::collections::{BTreeMap, HashSet};
use std::ops::Range;

use super::budget::Budget;
use super::object::{Dict, Object};
use super::parser::{Parser, is_blank};
use super::{PdfError, stream};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Entry {
    Free,
    At {
        offset: usize,
        generation: u16,
    },
    /// In an object stream.
    In {
        stream: u32,
        index: usize,
    },
}

/// How a cross-reference section is written; that of a hybrid is a table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Section {
    Table,
    Stream,
}

pub(super) type Entries = BTreeMap<u32, Entry>;

/// The highest object number (ISO 32000-1, annex C).
pub(super) const MAX_OBJECT: u64 = 8_388_607;

/// What an entry takes in a table. One in a stream costs the same, however well it compresses.
const ENTRY_LENGTH: usize = 20;

/// The newest entry of each object, and the trailer and the kind of the section at `start`.
pub(super) fn read(bytes: &[u8], start: u64) -> Result<(Entries, Dict, Section), PdfError> {
    let budget = Budget::default();
    let mut seen = HashSet::from([start]);
    let (mut entries, newest, kind) = read_section(bytes, start, &budget)?;
    let mut next = previous(&newest)?;
    while let Some(offset) = next {
        if !seen.insert(offset) {
            return Err(PdfError::XrefLoop { offset });
        }
        let (older, trailer, _) = read_section(bytes, offset, &budget)?;
        check_encryption(&newest, &trailer)?;
        for (number, entry) in older {
            entries.entry(number).or_insert(entry);
        }
        next = previous(&trailer)?;
    }
    check_size(&newest)?;
    Ok((entries, newest, kind))
}

fn previous(trailer: &Dict) -> Result<Option<u64>, PdfError> {
    offset(trailer, "/Prev")
}

fn offset(trailer: &Dict, entry: &'static str) -> Result<Option<u64>, PdfError> {
    let offset = match trailer.get(&entry[1..])? {
        None => return Ok(None),
        Some(Object::Int(offset)) => u64::try_from(*offset).ok(),
        Some(_) => None,
    };
    offset.map(Some).ok_or(PdfError::InvalidEntry(entry))
}

/// An encryption that only the older sections have, or another one, leaves objects that readers
/// decrypt in different ways. A linearized PDF may have it only in the newest section.
fn check_encryption(newest: &Dict, older: &Dict) -> Result<(), PdfError> {
    match older.get("Encrypt")? {
        Some(encryption) if newest.get("Encrypt")? != Some(encryption) => {
            Err(PdfError::InvalidEntry("/Encrypt"))
        }
        _ => Ok(()),
    }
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

/// Whether `bytes`, the start of a file, end where one of its revisions does.
pub(crate) fn ends_revision(bytes: &[u8]) -> bool {
    start(bytes).is_ok()
}

fn trim(bytes: &[u8]) -> &[u8] {
    let blanks = bytes.iter().rev().take_while(|b| is_blank(**b)).count();
    &bytes[..bytes.len() - blanks]
}

fn read_section(
    bytes: &[u8],
    offset: u64,
    budget: &Budget,
) -> Result<(Entries, Dict, Section), PdfError> {
    let at = usize::try_from(offset).map_err(|_| PdfError::NoXrefSection { offset })?;
    let mut parser = Parser::new(bytes, at);
    parser.skip_blanks();
    if !parser.eat("xref") {
        let (entries, dict) = read_stream(bytes, offset, budget)?;
        return Ok((entries, dict, Section::Stream));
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
    if let Some(offset) = self::offset(&trailer, "/XRefStm")? {
        let (hidden, dict) = read_stream(bytes, offset, budget)?;
        check_encryption(&trailer, &dict)?;
        for (number, entry) in hidden {
            // The table says that the objects of the stream are free, for readers without streams.
            let known = entries.entry(number).or_insert(entry);
            if *known == Entry::Free {
                *known = entry;
            }
        }
    }
    Ok((entries, trailer, Section::Table))
}

/// The entries and the dictionary of a cross-reference stream.
fn read_stream(bytes: &[u8], offset: u64, budget: &Budget) -> Result<(Entries, Dict), PdfError> {
    let missing = PdfError::NoXrefSection { offset };
    let start = usize::try_from(offset).map_err(|_| missing.clone())?;
    let mut parser = Parser::new(bytes, start);
    parser.skip_blanks();
    parser.header().map_err(|_| missing.clone())?;
    let Ok(Object::Dict(dict)) = parser.object() else {
        return Err(missing);
    };
    if dict.get("Type")? != Some(&Object::Name(b"XRef".to_vec())) {
        return Err(missing);
    }
    let data = stream::read(&mut parser, dict.get("Length")?)?;
    budget.spend(parser.pos - start)?;
    let plain = stream::decode(&dict, data, budget)?;
    let entries = read_rows(&dict, &plain, budget)?;
    Ok((entries, dict))
}

fn read_rows(dict: &Dict, plain: &[u8], budget: &Budget) -> Result<Entries, PdfError> {
    let widths = integers(dict, "/W")?.ok_or(PdfError::MissingEntry("/W"))?;
    let widths = match *widths.as_slice() {
        [kind @ 0..=8, second @ 0..=8, third @ 0..=8] => [kind, second, third],
        _ => return Err(PdfError::InvalidEntry("/W")),
    };
    let length = usize::try_from(widths.iter().sum::<u64>()).unwrap_or_default();
    if length == 0 {
        return Err(PdfError::InvalidEntry("/W"));
    }
    let index = match integers(dict, "/Index")? {
        Some(index) => index,
        None => vec![
            0,
            offset(dict, "/Size")?.ok_or(PdfError::MissingEntry("/Size"))?,
        ],
    };
    let mut rows = plain.chunks(length);
    budget.spend(rows.len().saturating_mul(ENTRY_LENGTH))?;
    let mut entries = Entries::new();
    for subsection in index.chunks(2) {
        let &[first, count] = subsection else {
            return Err(PdfError::InvalidEntry("/Index"));
        };
        for number in numbers(first, count)? {
            let row = rows.next().filter(|row| row.len() == length);
            let row = row.ok_or(PdfError::InvalidEntry("cross-reference stream"))?;
            if entries.insert(number, read_row(row, widths)?).is_some() {
                return Err(PdfError::InvalidEntry("cross-reference stream"));
            }
        }
    }
    if rows.next().is_some() {
        return Err(PdfError::InvalidEntry("cross-reference stream"));
    }
    Ok(entries)
}

fn integers(dict: &Dict, entry: &'static str) -> Result<Option<Vec<u64>>, PdfError> {
    let items = match dict.get(&entry[1..])? {
        None => return Ok(None),
        Some(Object::Array(items)) => items,
        Some(_) => return Err(PdfError::InvalidEntry(entry)),
    };
    let items = items.iter().map(|item| match item {
        Object::Int(value) => u64::try_from(*value).ok(),
        _ => None,
    });
    let items = items.collect::<Option<Vec<_>>>();
    items.map(Some).ok_or(PdfError::InvalidEntry(entry))
}

fn read_row(mut row: &[u8], widths: [u64; 3]) -> Result<Entry, PdfError> {
    let [kind, second, third] = widths.map(|width| {
        let width = usize::try_from(width).unwrap_or_default();
        let (field, rest) = row.split_at(width);
        row = rest;
        field.iter().fold(0, |value, b| value << 8 | u64::from(*b))
    });
    let kind = if widths[0] == 0 { 1 } else { kind };
    let entry = match kind {
        1 => at(second, third),
        2 => match (u32::try_from(second), usize::try_from(third)) {
            (Ok(stream), Ok(index)) => Some(Entry::In { stream, index }),
            _ => None,
        },
        // The standard makes the entries of the types it does not define name nothing.
        _ => Some(Entry::Free),
    };
    entry.ok_or(PdfError::InvalidEntry("cross-reference stream"))
}

fn at(offset: u64, generation: u64) -> Option<Entry> {
    let offset = usize::try_from(offset).ok()?;
    let generation = u16::try_from(generation).ok()?;
    Some(Entry::At { offset, generation })
}

/// The object numbers of a subsection.
fn numbers(first: u64, count: u64) -> Result<Range<u32>, PdfError> {
    let end = first.saturating_add(count);
    match (u32::try_from(first), u32::try_from(end)) {
        (Ok(first), Ok(last)) if end <= MAX_OBJECT + 1 => Ok(first..last),
        _ => Err(PdfError::Limit("the number of objects")),
    }
}

fn read_subsection(parser: &mut Parser<'_>, entries: &mut Entries) -> Result<(), PdfError> {
    let first = parser.unsigned()?;
    parser.skip_blanks();
    let count = parser.unsigned()?;
    for number in numbers(first, count)? {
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
    at(offset, generation).ok_or(error)
}
