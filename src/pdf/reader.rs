//! The objects of an open PDF.

use std::borrow::Cow;

use super::budget::Budget;
use super::object::{Dict, Id, Object};
use super::parser::Parser;
use super::xref::{self, Entries, Entry};
use super::{MAX_NESTING, PdfError, PdfVersion};

pub(crate) struct Pdf<'a> {
    pub(crate) bytes: &'a [u8],
    pub(super) entries: Entries,
    pub(super) trailer: Dict,
    /// The offset of the newest cross-reference section.
    pub(super) start: u64,
    pub(crate) catalog: Dict,
    pub(crate) version: PdfVersion,
}

impl<'a> Pdf<'a> {
    pub(crate) fn open(bytes: &'a [u8]) -> Result<Self, PdfError> {
        let version = bytes.strip_prefix(b"%PDF-").and_then(|rest| rest.get(..3));
        let version = version
            .and_then(PdfVersion::parse)
            .ok_or(PdfError::NoHeader)?;
        let start = xref::start(bytes)?;
        let (entries, trailer) = xref::read(bytes, start)?;
        let mut pdf = Self {
            bytes,
            entries,
            trailer,
            start,
            catalog: Dict::default(),
            version,
        };
        let root = pdf.trailer.get("Root")?;
        let root = root.ok_or(PdfError::MissingEntry("/Root"))?;
        let catalog_type = Object::Name(b"Catalog".to_vec());
        pdf.catalog = match pdf.reader().follow(root)?.into_owned() {
            Object::Dict(catalog) if catalog.get("Type")? == Some(&catalog_type) => catalog,
            _ => return Err(PdfError::InvalidEntry("/Root")),
        };
        if let Some(newer) = pdf.reader().lookup(&pdf.catalog, "Version")? {
            let newer = match &*newer {
                Object::Name(name) => PdfVersion::parse(name),
                _ => None,
            };
            pdf.version = version.max(newer.ok_or(PdfError::InvalidEntry("/Version"))?);
        }
        Ok(pdf)
    }

    /// A reader for one operation, with a budget of its own.
    pub(crate) fn reader(&self) -> Reader<'_> {
        Reader {
            pdf: self,
            budget: Budget::default(),
        }
    }
}

pub(crate) struct Reader<'p> {
    pdf: &'p Pdf<'p>,
    pub(crate) budget: Budget,
}

impl Reader<'_> {
    /// The object `id` names; null if there is none.
    fn resolve(&self, id: Id) -> Result<Object, PdfError> {
        let Some(&Entry::At { offset, generation }) = self.pdf.entries.get(&id.0) else {
            return Ok(Object::Null);
        };
        let mut parser = Parser::new(self.pdf.bytes, offset);
        parser.skip_blanks();
        if parser.header() != Ok((id.0, generation)) {
            return Err(PdfError::MisplacedObject { object: id.0 });
        }
        if generation != id.1 {
            return Ok(Object::Null);
        }
        let object = parser.object()?;
        parser.skip_blanks_and_comments();
        let stream = matches!(object, Object::Dict(_)) && parser.eat("stream");
        if !stream {
            parser.keyword("endobj")?;
        }
        self.budget.spend(parser.pos - offset)?;
        Ok(object)
    }

    /// `object`, or what it refers to.
    pub(crate) fn follow<'o>(&self, object: &'o Object) -> Result<Cow<'o, Object>, PdfError> {
        Ok(self.locate(object)?.1)
    }

    /// `object`, or what it refers to and the number of that object.
    pub(super) fn locate<'o>(
        &self,
        object: &'o Object,
    ) -> Result<(Option<Id>, Cow<'o, Object>), PdfError> {
        let mut object = Cow::Borrowed(object);
        let mut seen = Vec::new();
        while let Object::Ref(id) = *object {
            if seen.contains(&id) {
                return Err(PdfError::ReferenceLoop { object: id.0 });
            }
            if seen.len() == MAX_NESTING {
                return Err(PdfError::Limit("the length of a chain of references"));
            }
            seen.push(id);
            object = Cow::Owned(self.resolve(id)?);
        }
        Ok((seen.pop(), object))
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
