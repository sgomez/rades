//! The objects of an open PDF.

use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

use super::budget::Budget;
use super::crypt::{Access, Crypt};
use super::object::{Dict, Id, Object};
use super::object_stream::ObjectStream;
use super::parser::Parser;
use super::xref::{self, Entries, Entry, Section, Sections};
use super::{MAX_NESTING, PdfError, PdfVersion, stream};

pub(crate) struct Pdf<'a> {
    pub(crate) bytes: &'a [u8],
    pub(super) entries: Entries,
    pub(super) trailer: Dict,
    /// The offset of the newest cross-reference section.
    pub(super) start: u64,
    pub(super) section: Section,
    pub(crate) catalog: Dict,
    pub(crate) version: PdfVersion,
    pub(super) crypt: Option<Crypt>,
    /// Where each revision ends, the oldest first, as the chain of sections tells.
    pub(crate) ends: Vec<usize>,
}

/// What readers may share: how much they read, and the object streams of one PDF already decoded.
#[derive(Clone, Default)]
pub(crate) struct Memory {
    budget: Rc<Budget>,
    streams: Rc<RefCell<BTreeMap<u32, Rc<ObjectStream>>>>,
}

impl Memory {
    /// Of a PDF not read yet.
    pub(crate) fn new(budget: &Rc<Budget>) -> Self {
        Self {
            budget: Rc::clone(budget),
            streams: Rc::default(),
        }
    }
}

impl<'a> Pdf<'a> {
    /// Without a password, the empty one is tried.
    pub(crate) fn open(bytes: &'a [u8], password: Option<&str>) -> Result<Self, PdfError> {
        Self::open_with(bytes, password, &Memory::default())
    }

    pub(crate) fn open_with(
        bytes: &'a [u8],
        password: Option<&str>,
        memory: &Memory,
    ) -> Result<Self, PdfError> {
        let version = bytes.strip_prefix(b"%PDF-").and_then(|rest| rest.get(..3));
        let version = version
            .and_then(PdfVersion::parse)
            .ok_or(PdfError::NoHeader)?;
        let start = xref::start(bytes)?;
        let Sections {
            entries,
            trailer,
            kind: section,
            ends,
        } = xref::read(bytes, start, &memory.budget)?;
        let mut pdf = Self {
            bytes,
            entries,
            trailer,
            start,
            section,
            catalog: Dict::default(),
            version,
            crypt: None,
            ends,
        };
        // Before any other object, which may be encrypted.
        pdf.crypt = Crypt::open(&pdf.reader_with(memory), &pdf.trailer, password)?;
        let root = pdf.trailer.get("Root")?;
        let root = root.ok_or(PdfError::MissingEntry("/Root"))?;
        let catalog_type = Object::Name(b"Catalog".to_vec());
        let reader = pdf.reader_with(memory);
        let catalog = match reader.follow(root)?.into_owned() {
            Object::Dict(catalog) if catalog.get("Type")? == Some(&catalog_type) => catalog,
            _ => return Err(PdfError::InvalidEntry("/Root")),
        };
        let mut version = version;
        if let Some(newer) = reader.lookup(&catalog, "Version")? {
            let newer = match &*newer {
                Object::Name(name) => PdfVersion::parse(name),
                _ => None,
            };
            version = version.max(newer.ok_or(PdfError::InvalidEntry("/Version"))?);
        }
        pdf.catalog = catalog;
        pdf.version = version;
        Ok(pdf)
    }

    /// Where its newest cross-reference section starts.
    pub(crate) fn section_start(&self) -> usize {
        usize::try_from(self.start).unwrap_or(usize::MAX)
    }

    pub(crate) fn is_encrypted(&self) -> bool {
        self.crypt.is_some()
    }

    /// What the opener of the PDF may do: everything if it is not encrypted.
    pub(crate) fn access(&self) -> Access {
        self.crypt.as_ref().map_or(Access::FULL, Crypt::access)
    }

    /// A reader for one operation, with a budget of its own.
    pub(crate) fn reader(&self) -> Reader<'_> {
        self.reader_with(&Memory::default())
    }

    pub(crate) fn reader_with(&self, memory: &Memory) -> Reader<'_> {
        let Memory { budget, streams } = memory.clone();
        Reader {
            pdf: self,
            budget,
            streams,
        }
    }
}

pub(crate) struct Reader<'p> {
    pub(super) pdf: &'p Pdf<'p>,
    pub(crate) budget: Rc<Budget>,
    /// The object streams already decoded, by object number.
    streams: Rc<RefCell<BTreeMap<u32, Rc<ObjectStream>>>>,
}

/// What an object is or refers to.
pub(super) struct Found<'o> {
    /// The number of the object it refers to.
    pub(super) id: Option<Id>,
    pub(super) object: Cow<'o, Object>,
    /// Where the data of a stream starts, with its keyword; the object is then its dictionary.
    pub(super) data: Option<usize>,
}

impl<'p> Reader<'p> {
    /// The object `id` names; null if there is none.
    fn resolve(&self, id: Id) -> Result<(Object, Option<usize>), PdfError> {
        match self.pdf.entries.get(&id.0) {
            Some(&Entry::At { offset, generation }) => self.written(id, offset, generation),
            Some(&Entry::In { stream, index }) if id.1 == 0 => {
                let (object, scanned) = self.object_stream(stream)?.object(id.0, index);
                self.budget.spend(scanned)?;
                Ok((object?, None))
            }
            _ => Ok((Object::Null, None)),
        }
    }

    /// The object `id` names, which is at `offset` of the file, and where its data starts if it is a
    /// stream.
    fn written(
        &self,
        id: Id,
        offset: usize,
        generation: u16,
    ) -> Result<(Object, Option<usize>), PdfError> {
        let mut parser = Parser::new(self.pdf.bytes, offset);
        let object = parse(&mut parser, id, generation);
        // An error costs too: that of a lock does not stop the PDF from opening.
        self.budget.spend(parser.scanned(offset))?;
        let (object, data) = object?;
        let object = match &self.pdf.crypt {
            Some(crypt) => crypt.decrypt(object, (id.0, generation), &self.budget)?,
            None => object,
        };
        Ok((object, data))
    }

    fn object_stream(&self, number: u32) -> Result<Rc<ObjectStream>, PdfError> {
        if let Some(stream) = self.streams.borrow().get(&number) {
            return Ok(Rc::clone(stream));
        }
        let Some(&Entry::At { offset, generation }) = self.pdf.entries.get(&number) else {
            return Err(PdfError::MisplacedObject { object: number });
        };
        let (dict, data) = self.stream_at(offset, (number, generation))?;
        if dict.get("Type")? != Some(&Object::Name(b"ObjStm".to_vec())) {
            return Err(PdfError::InvalidEntry("object stream"));
        }
        let int = |entry| match self.outside(&dict, entry)? {
            None => Err(PdfError::MissingEntry(entry)),
            Some(Object::Int(value)) => {
                usize::try_from(value).map_err(|_| PdfError::InvalidEntry(entry))
            }
            Some(_) => Err(PdfError::InvalidEntry(entry)),
        };
        let (count, first) = (int("/N")?, int("/First")?);
        let plain = self.decoded(&dict, data, (number, generation))?;
        let stream = Rc::new(ObjectStream::new(number, plain, count, first)?);
        self.streams.borrow_mut().insert(number, Rc::clone(&stream));
        Ok(stream)
    }

    /// The dictionary and the data of the stream `id`, which is at `offset`, as they are written.
    fn stream_at(&self, offset: usize, id: Id) -> Result<(Dict, &'p [u8]), PdfError> {
        let mut parser = Parser::new(self.pdf.bytes, offset);
        let read = self.stream_in(&mut parser, id);
        self.budget.spend(parser.scanned(offset))?;
        read
    }

    fn stream_in(&self, parser: &mut Parser<'p>, id: Id) -> Result<(Dict, &'p [u8]), PdfError> {
        header(parser, id)?;
        let Object::Dict(dict) = parser.object()? else {
            return Err(PdfError::InvalidEntry("object stream"));
        };
        let data = stream::read(parser, self.outside(&dict, "/Length")?.as_ref())?;
        Ok((dict, data))
    }

    /// The data of a stream, decrypted and with its filters undone.
    fn decoded(&self, dict: &Dict, data: &[u8], id: Id) -> Result<Vec<u8>, PdfError> {
        stream::check_filters(dict)?;
        let data = match &self.pdf.crypt {
            Some(crypt) => crypt.decrypt_stream(data, id)?,
            None => Cow::Borrowed(data),
        };
        stream::decode(dict, &data, &self.budget)
    }

    /// The data of the stream that `object` is or refers to, with its filters undone.
    pub(crate) fn stream_data(
        &self,
        object: &Object,
        entry: &'static str,
    ) -> Result<Vec<u8>, PdfError> {
        let (id, found) = self.locate(object)?;
        let (Some(id), Object::Dict(_)) = (id, &*found) else {
            return Err(PdfError::InvalidEntry(entry));
        };
        match self.pdf.entries.get(&id.0) {
            Some(&Entry::At { offset, generation }) => {
                let (dict, data) = self.stream_at(offset, (id.0, generation))?;
                self.decoded(&dict, data, (id.0, generation))
            }
            _ => Err(PdfError::InvalidEntry(entry)),
        }
    }

    /// The value of an entry of an object stream or of the encryption. A referenced one may not be
    /// in an object stream itself, so that no stream needs another one to be read.
    pub(super) fn outside(
        &self,
        dict: &Dict,
        entry: &'static str,
    ) -> Result<Option<Object>, PdfError> {
        match dict.get(&entry[1..])? {
            Some(&Object::Ref(id)) => match self.pdf.entries.get(&id.0) {
                Some(&Entry::At { offset, generation }) => {
                    Ok(Some(self.written(id, offset, generation)?.0))
                }
                _ => Err(PdfError::InvalidEntry(entry)),
            },
            value => Ok(value.cloned()),
        }
    }

    /// Where the object `id` starts in the file; `None` if there is none or it is in an object
    /// stream.
    pub(crate) fn offset(&self, id: Id) -> Option<usize> {
        match self.pdf.entries.get(&id.0) {
            Some(&Entry::At { offset, .. }) => Some(offset),
            _ => None,
        }
    }

    /// `object`, or what it refers to.
    pub(crate) fn follow<'o>(&self, object: &'o Object) -> Result<Cow<'o, Object>, PdfError> {
        Ok(self.locate(object)?.1)
    }

    /// `object`, or what it refers to, and whether that is a stream.
    pub(crate) fn follow_any<'o>(
        &self,
        object: &'o Object,
    ) -> Result<(Cow<'o, Object>, bool), PdfError> {
        let found = self.find(object)?;
        Ok((found.object, found.data.is_some()))
    }

    /// `object`, or what it refers to and the number of that object.
    pub(crate) fn locate<'o>(
        &self,
        object: &'o Object,
    ) -> Result<(Option<Id>, Cow<'o, Object>), PdfError> {
        let found = self.find(object)?;
        Ok((found.id, found.object))
    }

    pub(super) fn find<'o>(&self, object: &'o Object) -> Result<Found<'o>, PdfError> {
        let mut object = Cow::Borrowed(object);
        let mut data = None;
        let mut seen = Vec::new();
        while let Object::Ref(id) = *object {
            if seen.contains(&id) {
                return Err(PdfError::ReferenceLoop { object: id.0 });
            }
            if seen.len() == MAX_NESTING {
                return Err(PdfError::Limit("the length of a chain of references"));
            }
            seen.push(id);
            let (next, start) = self.resolve(id)?;
            (object, data) = (Cow::Owned(next), start);
        }
        Ok(Found {
            id: seen.pop(),
            object,
            data,
        })
    }

    /// The value of `key`, whether direct or by reference; a null one is absent.
    pub(crate) fn lookup<'o>(
        &self,
        dict: &'o Dict,
        key: &str,
    ) -> Result<Option<Cow<'o, Object>>, PdfError> {
        let value = dict.get(key)?.map(|value| self.follow(value)).transpose()?;
        Ok(value.filter(|value| **value != Object::Null))
    }
}

/// The object `id` at the start of `parser`, which has this `generation`, null if `id` has another,
/// and where its data starts if it is a stream.
fn parse(
    parser: &mut Parser<'_>,
    id: Id,
    generation: u16,
) -> Result<(Object, Option<usize>), PdfError> {
    header(parser, (id.0, generation))?;
    if generation != id.1 {
        return Ok((Object::Null, None));
    }
    let object = parser.object()?;
    parser.skip_blanks_and_comments();
    let start = parser.pos;
    let stream = matches!(object, Object::Dict(_)) && parser.eat("stream");
    if !stream {
        parser.keyword("endobj")?;
    }
    Ok((object, stream.then_some(start)))
}

/// Reads the header of an object, which must be that of `id`.
fn header(parser: &mut Parser<'_>, id: Id) -> Result<(), PdfError> {
    parser.skip_blanks();
    if parser.header() != Ok(id) {
        return Err(PdfError::MisplacedObject { object: id.0 });
    }
    Ok(())
}
