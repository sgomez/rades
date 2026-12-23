//! Cross-reference tables, streams and trailers (ISO 32000-1, sections 7.5.4, 7.5.5 and 7.5.8).

#[cfg(test)]
mod tests;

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

/// The chain of sections of a file.
pub(super) struct Sections {
    /// The newest entry of each object.
    pub(super) entries: Entries,
    /// Those of the newest section.
    pub(super) trailer: Dict,
    pub(super) kind: Section,
    /// Where each revision ends, right after its `%%EOF`, the oldest first.
    pub(super) ends: Vec<usize>,
}

struct SectionRead {
    entries: Entries,
    trailer: Dict,
    kind: Section,
    /// Right after its `%%EOF`, if it is what follows.
    end: Option<usize>,
}

/// The section at `start` and those that its `/Prev` lead to.
pub(super) fn read(bytes: &[u8], start: u64, budget: &Budget) -> Result<Sections, PdfError> {
    let mut seen = HashSet::from([start]);
    let SectionRead {
        mut entries,
        trailer: newest,
        kind,
        end,
    } = read_section(bytes, start, budget)?;
    let mut ends = vec![end];
    let mut next = previous(&newest)?;
    while let Some(offset) = next {
        if !seen.insert(offset) {
            return Err(PdfError::XrefLoop { offset });
        }
        let older = read_section(bytes, offset, budget)?;
        check_encryption(&newest, &older.trailer)?;
        ends.push(older.end);
        for (number, entry) in older.entries {
            entries.entry(number).or_insert(entry);
        }
        next = previous(&older.trailer)?;
    }
    check_size(&newest)?;
    // The first section of a linearized PDF is before the one that its `/Prev` names.
    let mut increasing: Vec<usize> = Vec::new();
    for end in ends.into_iter().rev().flatten() {
        if increasing.last().is_none_or(|last| *last < end) {
            increasing.push(end);
        }
    }
    Ok(Sections {
        entries,
        trailer: newest,
        kind,
        ends: increasing,
    })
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
    start_before(&mut { bytes })
}

/// Reads back from the end of `rest`, which is left as what was not read.
fn start_before(rest: &mut &[u8]) -> Result<u64, PdfError> {
    *rest = trim(rest);
    *rest = rest.strip_suffix(b"%%EOF").ok_or(PdfError::NoEndOfFile)?;
    *rest = trim(rest);
    let digits = rest.iter().rev().take_while(|b| b.is_ascii_digit()).count();
    let (before, offset) = rest.split_at(rest.len() - digits);
    *rest = trim(before);
    if !rest.ends_with(b"startxref") {
        return Err(PdfError::NoStartXref);
    }
    let offset = Parser::new(offset, 0).unsigned();
    offset.map_err(|_| PdfError::NoStartXref)
}

/// Where the last revision of `bytes`, the start of a file, ends if only blanks follow it, and how
/// many bytes were read to tell.
pub(crate) fn revision_end(bytes: &[u8]) -> (Option<usize>, usize) {
    let mut rest = bytes;
    let start = start_before(&mut rest);
    let end = start.ok().map(|_| trim(bytes).len());
    (end, bytes.len() - rest.len())
}

/// How many blanks follow the revision of `bytes` that ends at `end`.
pub(crate) fn blanks_after(bytes: &[u8], end: usize) -> usize {
    bytes[end..].iter().take_while(|b| is_blank(**b)).count()
}

fn trim(bytes: &[u8]) -> &[u8] {
    let blanks = bytes.iter().rev().take_while(|b| is_blank(**b)).count();
    &bytes[..bytes.len() - blanks]
}

fn read_section(bytes: &[u8], offset: u64, budget: &Budget) -> Result<SectionRead, PdfError> {
    let at = usize::try_from(offset).map_err(|_| PdfError::NoXrefSection { offset })?;
    let mut parser = Parser::new(bytes, at);
    parser.skip_blanks();
    if !parser.eat("xref") {
        let (entries, trailer, end) = read_stream(bytes, offset, budget)?;
        return Ok(SectionRead {
            entries,
            trailer,
            kind: Section::Stream,
            end,
        });
    }
    let table = read_table(&mut parser);
    budget.spend_table(parser.scanned(at))?;
    let mut entries = table?;
    let start = parser.pos;
    let Object::Dict(trailer) = parser.object()? else {
        return Err(PdfError::InvalidEntry("trailer"));
    };
    let end = closing(&mut parser);
    budget.spend(parser.scanned(start))?;
    if let Some(offset) = self::offset(&trailer, "/XRefStm")? {
        let (hidden, dict, _) = read_stream(bytes, offset, budget)?;
        check_encryption(&trailer, &dict)?;
        for (number, entry) in hidden {
            // The table says that the objects of the stream are free, for readers without streams.
            let known = entries.entry(number).or_insert(entry);
            if *known == Entry::Free {
                *known = entry;
            }
        }
    }
    Ok(SectionRead {
        entries,
        trailer,
        kind: Section::Table,
        end,
    })
}

/// The entries of a table, up to its trailer.
fn read_table(parser: &mut Parser<'_>) -> Result<Entries, PdfError> {
    let mut entries = Entries::new();
    loop {
        parser.skip_blanks();
        if parser.eat("trailer") {
            return Ok(entries);
        }
        read_subsection(parser, &mut entries)?;
    }
}

/// Reads the `startxref` and the `%%EOF` after a section, and gives where they end.
fn closing(parser: &mut Parser<'_>) -> Option<usize> {
    parser.skip_blanks_and_comments();
    parser.eat("startxref").then_some(())?;
    parser.skip_blanks();
    parser.unsigned().ok()?;
    parser.skip_blanks();
    parser.eat("%%EOF").then_some(parser.pos)
}

/// The entries and the dictionary of a cross-reference stream, and where the revision it closes ends.
fn read_stream(
    bytes: &[u8],
    offset: u64,
    budget: &Budget,
) -> Result<(Entries, Dict, Option<usize>), PdfError> {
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
    let end = closing(&mut parser);
    budget.spend(parser.scanned(start))?;
    let plain = stream::decode(&dict, data, budget)?;
    let entries = read_rows(&dict, &plain, budget)?;
    Ok((entries, dict, end))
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
