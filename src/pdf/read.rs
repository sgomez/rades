//! Cross-reference sections, object lookup and the form of a PDF (ISO 32000-1, section 7.5).

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashSet};
use std::rc::Rc;

use super::object::{Parser, is_space};
use super::{Dict, Id, Object, PdfError, stream};

const MAX_OBJECTS: u64 = 8_388_607;
/// The decompressed size allowed for all the streams of a file.
const MAX_DECOMPRESSED: usize = 256 << 20;
const MAX_TREE: usize = 64;

/// The kind of the newest cross-reference section, which the next one copies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Section {
    Table,
    Stream,
}

#[derive(Debug, Clone, Copy)]
enum Entry {
    Free,
    At { offset: usize, generation: u16 },
    In { stream: u32, index: usize },
}

type Entries = BTreeMap<u32, Entry>;

/// The decoded content of an object stream and where each of its objects starts.
type ObjectStream = (Vec<u8>, Vec<(u32, usize)>);

pub(crate) struct Pdf<'a> {
    pub(crate) bytes: &'a [u8],
    entries: Entries,
    pub(crate) trailer: Dict,
    pub(crate) startxref: usize,
    pub(crate) section: Section,
    pub(crate) sections: usize,
    pub(crate) hybrid: bool,
    streams: RefCell<BTreeMap<u32, Rc<ObjectStream>>>,
    decompressed: Cell<usize>,
    largest: Cell<usize>,
}

/// A terminal form field with the values it inherits.
#[derive(Debug, Clone)]
pub(crate) struct Field {
    pub(crate) name: String,
    pub(crate) id: Option<Id>,
    pub(crate) dict: Dict,
    pub(crate) signature: bool,
    pub(crate) value: Option<Object>,
}

impl<'a> Pdf<'a> {
    pub(crate) fn open(bytes: &'a [u8]) -> Result<Self, PdfError> {
        if !bytes[..bytes.len().min(1024)]
            .windows(5)
            .any(|w| w == b"%PDF-")
        {
            return Err(PdfError::NotPdf);
        }
        let startxref = startxref(bytes)?;
        let mut pdf = Self {
            bytes,
            entries: Entries::new(),
            trailer: Dict::default(),
            startxref,
            section: Section::Table,
            sections: 0,
            hybrid: false,
            streams: RefCell::default(),
            decompressed: Cell::new(0),
            largest: Cell::new(0),
        };
        pdf.read_sections()?;
        if pdf.trailer.get("Encrypt").is_some() {
            return Err(PdfError::Encrypted);
        }
        Ok(pdf)
    }

    fn read_sections(&mut self) -> Result<(), PdfError> {
        let mut seen = HashSet::new();
        let mut next = Some(self.startxref);
        while let Some(offset) = next {
            if !seen.insert(offset) {
                return Err(PdfError::XrefLoop);
            }
            let (section, mut entries, trailer) = self.read_section(offset)?;
            if let Some(hidden) = trailer.get("XRefStm") {
                self.hybrid = true;
                let (_, hidden, _) = self.read_xref_stream(offset_of(hidden)?)?;
                for (number, entry) in hidden {
                    let slot = entries.entry(number).or_insert(entry);
                    if matches!(slot, Entry::Free) {
                        *slot = entry;
                    }
                }
            }
            for (number, entry) in entries {
                self.entries.entry(number).or_insert(entry);
            }
            next = trailer.get("Prev").map(offset_of).transpose()?;
            if self.sections == 0 {
                self.section = section;
                self.trailer = trailer;
            }
            self.sections += 1;
        }
        Ok(())
    }

    fn read_section(&self, offset: usize) -> Result<(Section, Entries, Dict), PdfError> {
        let mut parser = Parser::new(self.bytes, offset);
        if offset >= self.bytes.len() {
            return Err(PdfError::BadStartXref);
        }
        parser.skip_space();
        if !parser.eat(b"xref") {
            return self.read_xref_stream(offset);
        }
        let mut entries = Entries::new();
        loop {
            parser.skip_space();
            if parser.eat(b"trailer") {
                break;
            }
            let first = parser.unsigned()?;
            let count = parser.unsigned()?;
            if first.saturating_add(count) > MAX_OBJECTS {
                return Err(PdfError::Limit("object count"));
            }
            for number in first..first + count {
                let offset = parser.unsigned()?;
                let generation = parser.unsigned()?;
                parser.skip_space();
                let used = parser.eat(b"n");
                if !used {
                    parser.keyword("f")?;
                }
                let entry = match (usize::try_from(offset), u16::try_from(generation)) {
                    (Ok(offset), Ok(generation)) if used && offset > 0 => {
                        Entry::At { offset, generation }
                    }
                    _ => Entry::Free,
                };
                entries.insert(narrow(number)?, entry);
            }
        }
        match parser.object()? {
            Object::Dict(trailer) => Ok((Section::Table, entries, trailer)),
            _ => Err(PdfError::Missing("trailer")),
        }
    }

    fn read_xref_stream(&self, offset: usize) -> Result<(Section, Entries, Dict), PdfError> {
        let (_, object, data) = self.object_at(offset)?;
        let dict = object.as_dict().ok_or(PdfError::BadStartXref)?.clone();
        let data = match data {
            Some(data) if dict.get("Type").and_then(Object::as_name) == Some(b"XRef") => data,
            _ => return Err(PdfError::BadStartXref),
        };
        let plain = self.decompress(&dict, data)?;
        let ints = |key: &str| -> Option<Vec<u64>> {
            let items = dict.get(key)?.as_array()?;
            items
                .iter()
                .map(|n| u64::try_from(n.as_int()?).ok())
                .collect()
        };
        let widths = ints("W").ok_or(PdfError::Missing("/W"))?;
        let &[kind, second, third] = widths.as_slice() else {
            return Err(PdfError::Missing("/W"));
        };
        if [kind, second, third].iter().any(|w| *w > 8) || kind + second + third == 0 {
            return Err(PdfError::Missing("/W"));
        }
        let size = dict.get("Size").and_then(Object::as_int).unwrap_or(0);
        let index = ints("Index").unwrap_or_else(|| vec![0, u64::try_from(size).unwrap_or(0)]);
        let mut rows = plain.chunks_exact(usize::try_from(kind + second + third).unwrap_or(1));
        let mut entries = Entries::new();
        for range in index.chunks(2) {
            let (first, count) = (range[0], *range.get(1).unwrap_or(&0));
            if first.saturating_add(count) > MAX_OBJECTS {
                return Err(PdfError::Limit("object count"));
            }
            for number in first..first + count {
                let row = rows.next().ok_or(PdfError::Missing("/Index"))?;
                let mut at = 0;
                let mut field = |width: u64| {
                    let width = usize::try_from(width).unwrap_or(0);
                    at += width;
                    row[at - width..at]
                        .iter()
                        .fold(0u64, |n, b| n << 8 | u64::from(*b))
                };
                let kind = if kind == 0 { 1 } else { field(kind) };
                let (second, third) = (field(second), field(third));
                let entry = match kind {
                    1 => Entry::At {
                        offset: usize::try_from(second).map_err(|_| PdfError::BadStartXref)?,
                        generation: u16::try_from(third).unwrap_or(0),
                    },
                    2 => Entry::In {
                        stream: narrow(second)?,
                        index: usize::try_from(third).unwrap_or(usize::MAX),
                    },
                    _ => Entry::Free,
                };
                entries.insert(narrow(number)?, entry);
            }
        }
        Ok((Section::Stream, entries, dict))
    }

    fn decompress(&self, dict: &Dict, data: &[u8]) -> Result<Vec<u8>, PdfError> {
        let plain = stream::decode(dict, data)?;
        self.decompressed.set(self.decompressed.get() + plain.len());
        self.largest.set(self.largest.get().max(plain.len()));
        if self.decompressed.get() > MAX_DECOMPRESSED {
            return Err(PdfError::Limit("total decompressed size"));
        }
        Ok(plain)
    }

    /// The object at `offset` and the raw data of its stream, if it is one.
    fn object_at(&self, offset: usize) -> Result<(Id, Object, Option<&'a [u8]>), PdfError> {
        let mut parser = Parser::new(self.bytes, offset);
        let id = parser.header()?;
        let object = parser.object()?;
        parser.skip_space();
        let Some(dict) = object.as_dict() else {
            return Ok((id, object, None));
        };
        if !parser.eat(b"stream") {
            return Ok((id, object, None));
        }
        if !parser.eat(b"\r\n") {
            parser.eat(b"\n");
        }
        let length = match dict.get("Length") {
            Some(Object::Ref(id)) => self.resolve(*id)?.as_int(),
            Some(length) => length.as_int(),
            None => None,
        };
        let data = length
            .and_then(|n| parser.pos.checked_add(usize::try_from(n).ok()?))
            .and_then(|end| self.bytes.get(parser.pos..end))
            .ok_or_else(|| PdfError::BadStream("wrong /Length".to_owned()))?;
        Ok((id, object, Some(data)))
    }

    /// The object `id` names; null if there is none.
    pub(crate) fn resolve(&self, id: Id) -> Result<Object, PdfError> {
        match self.entries.get(&id.0) {
            None | Some(Entry::Free) => Ok(Object::Null),
            Some(&Entry::At { offset, generation }) => {
                let misplaced = PdfError::Misplaced { object: id.0 };
                if Parser::new(self.bytes, offset).header() != Ok((id.0, generation)) {
                    return Err(misplaced);
                }
                if generation != id.1 {
                    return Ok(Object::Null);
                }
                self.object_at_shallow(offset)
            }
            Some(&Entry::In { stream, index }) => self.compressed(stream, id.0, index),
        }
    }

    /// The object at `offset` without looking for its stream.
    fn object_at_shallow(&self, offset: usize) -> Result<Object, PdfError> {
        let mut parser = Parser::new(self.bytes, offset);
        parser.header()?;
        parser.object()
    }

    fn compressed(&self, stream: u32, number: u32, index: usize) -> Result<Object, PdfError> {
        let cached = self.streams.borrow().get(&stream).cloned();
        let content = if let Some(content) = cached {
            content
        } else {
            let content = Rc::new(self.object_stream(stream)?);
            self.streams.borrow_mut().insert(stream, content.clone());
            content
        };
        let (plain, objects) = &*content;
        let at = objects
            .get(index)
            .filter(|(n, _)| *n == number)
            .or_else(|| objects.iter().find(|(n, _)| *n == number))
            .ok_or(PdfError::Misplaced { object: number })?;
        Parser::new(plain, at.1).object()
    }

    fn object_stream(&self, number: u32) -> Result<ObjectStream, PdfError> {
        let misplaced = PdfError::Misplaced { object: number };
        let Some(&Entry::At { offset, .. }) = self.entries.get(&number) else {
            return Err(misplaced);
        };
        let (id, object, data) = self.object_at(offset)?;
        let (Some(dict), Some(data)) = (object.as_dict(), data) else {
            return Err(misplaced);
        };
        if id.0 != number {
            return Err(misplaced);
        }
        let int = |key| {
            dict.get(key)
                .and_then(Object::as_int)
                .and_then(|n| usize::try_from(n).ok())
                .ok_or(PdfError::Missing("/ObjStm entries"))
        };
        let (count, first) = (int("N")?, int("First")?);
        let plain = self.decompress(dict, data)?;
        let mut parser = Parser::new(&plain, 0);
        let mut objects = Vec::new();
        for _ in 0..count {
            let number = narrow(parser.unsigned()?)?;
            let offset = usize::try_from(parser.unsigned()?).unwrap_or(usize::MAX);
            objects.push((number, first.saturating_add(offset)));
        }
        Ok((plain, objects))
    }

    /// `object`, or what it refers to.
    pub(crate) fn follow(&self, object: &Object) -> Result<Object, PdfError> {
        let mut object = object.clone();
        for _ in 0..MAX_TREE {
            match object {
                Object::Ref(id) => object = self.resolve(id)?,
                object => return Ok(object),
            }
        }
        Err(PdfError::Limit("reference chain"))
    }

    pub(crate) fn lookup(&self, dict: &Dict, key: &str) -> Result<Option<Object>, PdfError> {
        let value = dict.get(key).map(|v| self.follow(v)).transpose()?;
        Ok(value.filter(|v| *v != Object::Null))
    }

    /// Decompressed bytes in total and in the largest stream, and how many objects there are.
    pub(crate) fn figures(&self) -> [usize; 3] {
        [
            self.decompressed.get(),
            self.largest.get(),
            self.entries.len(),
        ]
    }

    pub(crate) fn next_number(&self) -> u32 {
        let size = self.trailer.get("Size").and_then(Object::as_int);
        let size = size.and_then(|n| u32::try_from(n).ok()).unwrap_or(0);
        let last = self.entries.keys().next_back().map_or(0, |n| n + 1);
        size.max(last).max(1)
    }

    pub(crate) fn catalog(&self) -> Result<(Id, Dict), PdfError> {
        let id = self.trailer.get("Root").and_then(Object::as_ref);
        let id = id.ok_or(PdfError::Missing("/Root"))?;
        match self.resolve(id)? {
            Object::Dict(dict) => Ok((id, dict)),
            _ => Err(PdfError::Missing("catalog")),
        }
    }

    pub(crate) fn first_page(&self) -> Result<Id, PdfError> {
        let missing = PdfError::Missing("first page");
        let (_, catalog) = self.catalog()?;
        let root = catalog.get("Pages").and_then(Object::as_ref);
        let mut seen = HashSet::new();
        let mut stack = vec![root.ok_or_else(|| missing.clone())?];
        while let Some(id) = stack.pop() {
            if !seen.insert(id) {
                return Err(PdfError::Limit("page tree"));
            }
            let Object::Dict(node) = self.resolve(id)? else {
                continue;
            };
            match self.lookup(&node, "Kids")? {
                Some(Object::Array(kids)) => {
                    stack.extend(kids.iter().rev().filter_map(Object::as_ref));
                }
                _ => return Ok(id),
            }
        }
        Err(missing)
    }

    /// Every terminal field of the form.
    pub(crate) fn fields(&self) -> Result<Vec<Field>, PdfError> {
        let (_, catalog) = self.catalog()?;
        let mut found = Vec::new();
        if let Some(Object::Dict(form)) = self.lookup(&catalog, "AcroForm")? {
            if let Some(Object::Array(fields)) = self.lookup(&form, "Fields")? {
                let mut seen = HashSet::new();
                for field in &fields {
                    self.walk(field, &Field::root(), &mut seen, &mut found, 0)?;
                }
            }
        }
        Ok(found)
    }

    fn walk(
        &self,
        object: &Object,
        parent: &Field,
        seen: &mut HashSet<Id>,
        found: &mut Vec<Field>,
        depth: usize,
    ) -> Result<(), PdfError> {
        if depth > MAX_TREE {
            return Err(PdfError::Limit("field nesting"));
        }
        let id = object.as_ref();
        if id.is_some_and(|id| !seen.insert(id)) {
            return Ok(());
        }
        let Object::Dict(dict) = self.follow(object)? else {
            return Ok(());
        };
        let mut field = parent.clone();
        if let Some(partial) = self.lookup(&dict, "T")?.and_then(|t| t.as_text()) {
            if !field.name.is_empty() {
                field.name.push('.');
            }
            field.name.push_str(&partial);
        }
        if let Some(kind) = self.lookup(&dict, "FT")? {
            field.signature = kind.as_name() == Some(b"Sig");
        }
        if let Some(value) = dict.get("V") {
            field.value = Some(value.clone());
        }
        field.id = id;
        field.dict = dict;
        let mut kids = Vec::new();
        if let Some(Object::Array(all)) = self.lookup(&field.dict, "Kids")? {
            for kid in all {
                if matches!(self.follow(&kid)?, Object::Dict(k) if k.get("T").is_some()) {
                    kids.push(kid);
                }
            }
        }
        if kids.is_empty() {
            found.push(field);
            return Ok(());
        }
        for kid in &kids {
            self.walk(kid, &field, seen, found, depth + 1)?;
        }
        Ok(())
    }
}

impl Field {
    fn root() -> Self {
        Self {
            name: String::new(),
            id: None,
            dict: Dict::default(),
            signature: false,
            value: None,
        }
    }
}

fn narrow(number: u64) -> Result<u32, PdfError> {
    u32::try_from(number).map_err(|_| PdfError::Limit("object count"))
}

fn offset_of(object: &Object) -> Result<usize, PdfError> {
    object
        .as_int()
        .and_then(|n| usize::try_from(n).ok())
        .ok_or(PdfError::BadStartXref)
}

/// The offset after the last `startxref`, which only blanks may separate from the end.
fn startxref(bytes: &[u8]) -> Result<usize, PdfError> {
    let blank = bytes.iter().rev().take_while(|b| is_space(**b)).count();
    let end = &bytes[..bytes.len() - blank];
    let end = end.strip_suffix(b"%%EOF").ok_or(PdfError::NoEndOfFile)?;
    let keyword = b"startxref";
    let tail = end.len().saturating_sub(1024);
    let at = end[tail..]
        .windows(keyword.len())
        .rposition(|w| w == keyword)
        .ok_or(PdfError::BadStartXref)?;
    let offset = Parser::new(end, tail + at + keyword.len())
        .unsigned()
        .map_err(|_| PdfError::BadStartXref)?;
    usize::try_from(offset)
        .ok()
        .filter(|offset| *offset > 0 && *offset < bytes.len())
        .ok_or(PdfError::BadStartXref)
}
