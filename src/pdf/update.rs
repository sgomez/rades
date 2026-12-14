//! Appending a revision (ISO 32000-1, section 7.5.6).

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;
use std::ops::Range;

use rand_core::CryptoRng;

use super::object::{Dict, Id, Object};
use super::parser::Parser;
use super::reader::Reader;
use super::write::hex;
use super::xref::{MAX_OBJECT, Section};
use super::{Page, Pdf, PdfError, pages};
use crate::DigestAlgorithm;

/// The widest `/ByteRange` of a file whose offsets fit a cross-reference table.
const BYTE_RANGE_LEN: usize = "[0 9999999999 9999999999 9999999999]".len();
const MAX_OFFSET: u64 = 9_999_999_999;
/// The length of the second half of the `/ID`, that of the MD5 the standard suggests.
const ID_LEN: usize = 16;
/// The bytes of the type, the offset and the generation in a cross-reference stream.
const WIDTHS: [usize; 3] = [1, 5, 2];
/// What tells how the data of another section is written, or where more of it is.
const NOT_INHERITED: [&str; 7] = [
    "Filter",
    "DecodeParms",
    "DL",
    "F",
    "FFilter",
    "FDecodeParms",
    "XRefStm",
];

/// The offset and the generation of each object of the revision.
type Offsets = BTreeMap<u32, (usize, u16)>;

/// The objects a new revision adds or replaces.
pub(crate) struct Update<'p> {
    pdf: &'p Pdf<'p>,
    reader: Reader<'p>,
    objects: BTreeMap<u32, (u16, Object)>,
    /// The arrays that [`Update::append`] leaves as they are.
    shared: HashSet<Id>,
    next: u64,
}

/// A PDF whose last revision has reserved space to fill.
#[derive(Debug, Clone)]
pub(crate) struct Revision {
    bytes: Vec<u8>,
    /// Where the `/Contents` string is, with its delimiters.
    space: Range<usize>,
}

impl<'p> Update<'p> {
    pub(crate) fn new(pdf: &'p Pdf<'p>) -> Result<Self, PdfError> {
        let used = pdf.entries.keys().next_back();
        let free = used.map_or(1, |number| u64::from(*number) + 1);
        let size = match pdf.trailer.get("Size")? {
            Some(Object::Int(size)) => u64::try_from(*size).unwrap_or(0),
            _ => 0,
        };
        Ok(Self {
            pdf,
            reader: pdf.reader(),
            objects: BTreeMap::new(),
            shared: HashSet::new(),
            next: free.max(size),
        })
    }

    /// The objects put, by number, for a file that is not an update.
    pub(crate) fn into_objects(self) -> impl Iterator<Item = (Id, Object)> {
        let objects = self.objects.into_iter();
        objects.map(|(number, (generation, object))| ((number, generation), object))
    }

    /// The number of a new object.
    pub(crate) fn new_id(&mut self) -> Result<Id, PdfError> {
        let number = u32::try_from(self.next).ok();
        let number = number.filter(|_| self.next <= MAX_OBJECT);
        self.next += 1;
        Ok((number.ok_or(PdfError::Limit("the number of objects"))?, 0))
    }

    pub(crate) fn put(&mut self, id: Id, object: Object) {
        self.objects.insert(id.0, (id.1, object));
    }

    /// What `object` is or refers to as this revision leaves it, and the number of that object;
    /// null and no number if it names nothing.
    pub(crate) fn locate(&self, object: &Object) -> Result<(Option<Id>, Object), PdfError> {
        let (id, object) = self.reader.locate(object)?;
        if let Some((_, changed)) = id.and_then(|id| self.objects.get(&id.0)) {
            return Ok((id, changed.clone()));
        }
        let id = id.filter(|_| *object != Object::Null);
        Ok((id, object.into_owned()))
    }

    /// Makes [`Update::append`] copy an array that `pages` share as `/Annots`, with each other or
    /// with the `/Fields` of the form, so that a visible annotation is only where it is added.
    pub(crate) fn split_shared_arrays(&mut self, pages: &[Page]) -> Result<(), PdfError> {
        let form = self.catalog_dict("/AcroForm")?;
        let fields = match form.get("Fields")? {
            Some(fields) => self.locate(fields)?.0,
            None => None,
        };
        let mut seen = HashSet::new();
        let arrays = pages.iter().filter_map(|page| page.annots).chain(fields);
        self.shared.extend(arrays.filter(|id| !seen.insert(*id)));
        Ok(())
    }

    /// Makes [`Update::append`] copy the `arrays`, which hold the `/Kids` of a field, instead of
    /// writing them again.
    pub(crate) fn keep_out_of(&mut self, arrays: &HashSet<Id>) {
        self.shared.extend(arrays);
    }

    /// Adds `item` to the array in an entry such as `/Annots` of `dict`, which the caller puts back:
    /// the array may be in it, an object of its own or missing. `/Fields` and `/Annots` may share
    /// one, which gets the item once unless [`Update::split_shared_arrays`] separates them.
    pub(crate) fn append(
        &mut self,
        dict: &mut Dict,
        entry: &'static str,
        item: Object,
    ) -> Result<(), PdfError> {
        let key = entry.trim_start_matches('/');
        let (id, array) = match dict.get(key)? {
            Some(array) => self.locate(array)?,
            None => (None, Object::Null),
        };
        let mut items = match array {
            Object::Null => Vec::new(),
            Object::Array(items) => items,
            _ => return Err(PdfError::InvalidEntry(entry)),
        };
        if !items.contains(&item) {
            items.push(item);
        }
        match id.filter(|id| !self.shared.contains(id)) {
            Some(id) => self.put(id, Object::Array(items)),
            None => dict.set(key, Object::Array(items)),
        }
        Ok(())
    }

    pub(crate) fn catalog_id(&self) -> Result<Id, PdfError> {
        Ok(self.catalog()?.0)
    }

    fn catalog(&self) -> Result<(Id, Dict), PdfError> {
        let root = self.pdf.trailer.get("Root")?;
        let root = root.ok_or(PdfError::MissingEntry("/Root"))?;
        match self.locate(root)? {
            (Some(id), Object::Dict(catalog)) => Ok((id, catalog)),
            _ => Err(PdfError::InvalidEntry("/Root")),
        }
    }

    /// The dictionary in an entry such as `/AcroForm` of the catalog; empty if there is none.
    pub(crate) fn catalog_dict(&self, entry: &'static str) -> Result<Dict, PdfError> {
        Ok(self.locate_in_catalog(entry)?.1)
    }

    /// Puts back what [`Update::catalog_dict`] gave: in the catalog, or in the object of its own
    /// that it was.
    pub(crate) fn set_catalog_dict(
        &mut self,
        entry: &'static str,
        dict: Dict,
    ) -> Result<(), PdfError> {
        if let (Some(id), _) = self.locate_in_catalog(entry)? {
            self.put(id, Object::Dict(dict));
            return Ok(());
        }
        let (id, mut catalog) = self.catalog()?;
        catalog.set(entry.trim_start_matches('/'), Object::Dict(dict));
        self.put(id, Object::Dict(catalog));
        Ok(())
    }

    fn locate_in_catalog(&self, entry: &'static str) -> Result<(Option<Id>, Dict), PdfError> {
        let (_, catalog) = self.catalog()?;
        let Some(value) = catalog.get(entry.trim_start_matches('/'))? else {
            return Ok((None, Dict::default()));
        };
        match self.locate(value)? {
            (_, Object::Null) => Ok((None, Dict::default())),
            (id, Object::Dict(dict)) => Ok((id, dict)),
            _ => Err(PdfError::InvalidEntry(entry)),
        }
    }

    pub(crate) fn first_page(&self) -> Result<(Id, Dict), PdfError> {
        pages::first(&self.reader, &self.pdf.catalog)
    }

    /// Lays out the revision, with the signature `dict` as the object `id` and `reserved` bytes of
    /// space for its `/Contents`. An encrypted PDF gets it encrypted, with `rng` for the IVs.
    pub(crate) fn reserve(
        mut self,
        id: Id,
        dict: Dict,
        reserved: usize,
        rng: &mut impl CryptoRng,
    ) -> Result<Revision, PdfError> {
        let start = self.pdf.bytes.len();
        let digits = reserved.checked_mul(2);
        let digits = digits.ok_or(PdfError::Limit("the size of the file"))?;
        check_file_size((start as u64).saturating_add(digits as u64))?;
        let mut added = Vec::new();
        if !self.pdf.bytes.ends_with(b"\n") {
            added.push(b'\n');
        }
        let mut offsets = Offsets::new();
        for (number, (generation, object)) in std::mem::take(&mut self.objects) {
            let object = self.encrypt(object, (number, generation), rng)?;
            offsets.insert(number, (start + added.len(), generation));
            added.extend(format!("{number} {generation} obj\n").bytes());
            object.write(&mut added);
            added.extend(b"\nendobj\n");
        }
        offsets.insert(id.0, (start + added.len(), id.1));
        added.extend(format!("{} {} obj\n<<", id.0, id.1).bytes());
        if let Object::Dict(dict) = self.encrypt(Object::Dict(dict), id, rng)? {
            dict.write_entries(&mut added);
        }
        added.extend(b" /ByteRange ");
        let byte_range = start + added.len();
        added.resize(added.len() + BYTE_RANGE_LEN, b' ');
        added.extend(b" /Contents ");
        let space = start + added.len();
        added.push(b'<');
        added.resize(added.len() + digits, b'0');
        added.push(b'>');
        let space = space..start + added.len();
        added.extend(b" >>\nendobj\n");
        self.write_section(offsets, &mut added)?;

        let mut bytes = Vec::with_capacity(start + added.len());
        bytes.extend(self.pdf.bytes);
        bytes.extend(added);
        check_file_size(bytes.len() as u64)?;
        let after = bytes.len() - space.end;
        let range = format!("[0 {} {} {after}]", space.start, space.end);
        bytes[byte_range..byte_range + range.len()].copy_from_slice(range.as_bytes());
        Ok(Revision { bytes, space })
    }

    fn encrypt(
        &self,
        object: Object,
        id: Id,
        rng: &mut impl CryptoRng,
    ) -> Result<Object, PdfError> {
        match &self.pdf.crypt {
            Some(crypt) => crypt.encrypt(object, id, rng),
            None => Ok(object),
        }
    }

    /// The first half of the `/ID`, and a second one from the content; none if there was none.
    fn file_id(&self, added: &[u8]) -> Result<Option<Object>, PdfError> {
        let id = self.reader.lookup(&self.pdf.trailer, "ID")?;
        let first = match id.as_deref() {
            None => return Ok(None),
            Some(Object::Array(halves)) if halves.len() == 2 => halves[0].clone(),
            Some(_) => return Err(PdfError::InvalidEntry("/ID")),
        };
        let mut second = DigestAlgorithm::Sha256.digest_parts(&[self.pdf.bytes, added]);
        second.truncate(ID_LEN);
        Ok(Some(Object::Array(vec![first, Object::Str(second)])))
    }

    /// Writes a cross-reference section of the same kind as the newest one.
    fn write_section(&mut self, mut offsets: Offsets, added: &mut Vec<u8>) -> Result<(), PdfError> {
        let at = self.pdf.bytes.len() + added.len();
        let stream = match self.pdf.section {
            Section::Table => None,
            Section::Stream => Some(self.new_id()?),
        };
        let mut trailer = self.pdf.trailer.clone();
        for entry in NOT_INHERITED {
            trailer.remove(entry);
        }
        trailer.set("Size", integer(self.next)?);
        trailer.set("Prev", integer(self.pdf.start)?);
        if let Some(id) = self.file_id(added)? {
            trailer.set("ID", id);
        }
        if let Some(id) = stream {
            offsets.insert(id.0, (at, id.1));
            write_stream(id, trailer, &offsets, added)?;
        } else {
            write_table(trailer, &offsets, added);
        }
        added.extend(format!("\nstartxref\n{at}\n%%EOF\n").bytes());
        Ok(())
    }
}

/// Refuses a file too long for the offsets of a cross-reference table.
fn check_file_size(length: u64) -> Result<(), PdfError> {
    if length > MAX_OFFSET {
        return Err(PdfError::Limit("the size of the file"));
    }
    Ok(())
}

fn write_table(trailer: Dict, offsets: &Offsets, added: &mut Vec<u8>) {
    let mut text = "xref\n".to_owned();
    for (first, entries) in runs(offsets) {
        let _ = writeln!(text, "{first} {}", entries.len());
        for (offset, generation) in entries {
            let _ = writeln!(text, "{offset:010} {generation:05} n ");
        }
    }
    added.extend(text.bytes());
    added.extend(b"trailer\n");
    Object::Dict(trailer).write(added);
}

fn write_stream(
    id: Id,
    mut dict: Dict,
    offsets: &Offsets,
    added: &mut Vec<u8>,
) -> Result<(), PdfError> {
    let mut index = Vec::new();
    let mut rows = Vec::new();
    for (first, entries) in runs(offsets) {
        index.push(Object::Int(first.into()));
        index.push(integer(entries.len() as u64)?);
        for (offset, generation) in entries {
            rows.push(1);
            rows.extend(&(offset as u64).to_be_bytes()[8 - WIDTHS[1]..]);
            rows.extend(generation.to_be_bytes());
        }
    }
    let widths = WIDTHS.map(|width| integer(width as u64));
    dict.set(
        "W",
        Object::Array(widths.into_iter().collect::<Result<_, _>>()?),
    );
    dict.set("Index", Object::Array(index));
    dict.set("Length", integer(rows.len() as u64)?);
    added.extend(format!("{} {} obj\n", id.0, id.1).bytes());
    Object::Dict(dict).write(added);
    added.extend(b"\nstream\n");
    added.extend(rows);
    added.extend(b"\nendstream\nendobj");
    Ok(())
}

fn integer(number: u64) -> Result<Object, PdfError> {
    let number = i64::try_from(number);
    number
        .map(Object::Int)
        .map_err(|_| PdfError::Limit("the size of the file"))
}

/// The entries of consecutive object numbers, after the first of those numbers.
fn runs(offsets: &Offsets) -> Vec<(u32, Vec<(usize, u16)>)> {
    let mut runs: Vec<(u32, Vec<_>)> = Vec::new();
    let mut previous = None;
    for (number, entry) in offsets {
        match runs.last_mut() {
            Some((_, entries)) if previous == number.checked_sub(1) => entries.push(*entry),
            _ => runs.push((*number, vec![*entry])),
        }
        previous = Some(*number);
    }
    runs
}

/// Where the `/Contents` of a signature with these `/ByteRange` is, with its delimiters.
///
/// # Errors
/// [`PdfError::InvalidEntry`] if the ranges do not leave out just that string, in hexadecimal.
pub(crate) fn reserved_space(
    pdf: &Pdf<'_>,
    ranges: &[Range<usize>],
    contents: &[u8],
) -> Result<Range<usize>, PdfError> {
    let invalid = PdfError::InvalidEntry("/ByteRange");
    let [before, after] = ranges else {
        return Err(invalid);
    };
    let space = before.end..after.start;
    let mut parser = Parser::new(pdf.bytes, space.start);
    let hexadecimal = pdf.bytes[space.start..].starts_with(b"<");
    let written = hexadecimal.then(|| parser.object());
    if written != Some(Ok(Object::Str(contents.to_vec()))) || parser.pos != space.end {
        return Err(invalid);
    }
    Ok(space)
}

impl Revision {
    /// A signed PDF, to fill its [`reserved_space`] again.
    pub(crate) fn signed(pdf: &Pdf<'_>, space: Range<usize>) -> Self {
        let bytes = pdf.bytes.to_vec();
        Self { bytes, space }
    }

    /// The bytes that [`Revision::fill`] takes.
    pub(crate) fn capacity(&self) -> usize {
        (self.space.len() - 2) / 2
    }

    /// The digest of everything but the reserved space.
    pub(crate) fn digest(&self, algorithm: DigestAlgorithm) -> Vec<u8> {
        let (before, after) = (
            &self.bytes[..self.space.start],
            &self.bytes[self.space.end..],
        );
        algorithm.digest_parts(&[before, after])
    }

    /// The whole PDF with `content` in the reserved space, and zeros after it.
    pub(crate) fn fill(mut self, content: &[u8]) -> Result<Vec<u8>, PdfError> {
        let space = &mut self.bytes[self.space.start + 1..self.space.end - 1];
        let reserved = space.len() / 2;
        if content.len() > reserved {
            return Err(PdfError::NotEnoughSpace {
                needed: content.len(),
                reserved,
            });
        }
        let padded = hex(content).chain(std::iter::repeat(b'0'));
        for (digit, written) in space.iter_mut().zip(padded) {
            *digit = written;
        }
        Ok(self.bytes)
    }
}
