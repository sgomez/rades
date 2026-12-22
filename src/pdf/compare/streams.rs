//! Whether two streams hold the same, however each is compressed.

use std::borrow::Cow;

use super::{Comparison, Step};
use crate::pdf::object::{Dict, Id, Object};
use crate::pdf::parser::Parser;
use crate::pdf::reader::{Found, Reader};
use crate::pdf::{PdfError, stream};

/// The entries that tell how the data is written.
pub(super) const CODING: [&str; 3] = ["Length", "Filter", "DecodeParms"];

/// A stream as it is written.
struct Written<'r, 'p> {
    reader: &'r Reader<'p>,
    id: Id,
    start: usize,
    dict: &'r Dict,
    length: Option<Object>,
    filters: Vec<Filter>,
}

#[derive(PartialEq)]
struct Filter {
    name: Object,
    parms: Object,
}

impl<P: Copy + Ord> Comparison<'_, '_, P> {
    /// Compares the data of two streams and the parameters of the filters left in it.
    pub(super) fn streams(&mut self, one: &Found<'_>, other: &Found<'_>) -> Result<(), PdfError> {
        let one = Written::new(self.older, one)?;
        let other = Written::new(self.newer, other)?;
        if one.is_at_the_same_place(&other) {
            return self.parameters(&one.filters, &other.filters);
        }
        let (left, data) = one.undo()?;
        let (other_left, other_data) = other.undo()?;
        let names = |filters: &[Filter]| -> Vec<Object> {
            filters.iter().map(|filter| filter.name.clone()).collect()
        };
        if data != other_data || names(left) != names(other_left) {
            return self.differ();
        }
        self.parameters(left, other_left)
    }

    fn parameters(&mut self, one: &[Filter], other: &[Filter]) -> Result<(), PdfError> {
        self.at.steps.push(Step::Key(b"DecodeParms".to_vec()));
        for (one, other) in one.iter().zip(other) {
            self.values(&one.parms, &other.parms)?;
        }
        self.at.steps.pop();
        Ok(())
    }
}

/// The data of a stream in clear with its filters undone as far as rades can.
pub(super) fn data(reader: &Reader<'_>, found: &Found<'_>) -> Result<Vec<u8>, PdfError> {
    Ok(Written::new(reader, found)?.undo()?.1.into_owned())
}

impl<'r, 'p> Written<'r, 'p> {
    fn new(reader: &'r Reader<'p>, found: &'r Found<'_>) -> Result<Self, PdfError> {
        let (Some(id), Some(start), Object::Dict(dict)) = (found.id, found.data, &*found.object)
        else {
            return Err(PdfError::InvalidEntry("stream"));
        };
        let length = reader.lookup(dict, "Length")?.map(Cow::into_owned);
        Ok(Self {
            reader,
            id,
            start,
            dict,
            length,
            filters: filters(reader, dict)?,
        })
    }

    /// Whether both are the same bytes of the file read in the same way.
    fn is_at_the_same_place(&self, other: &Written<'_, '_>) -> bool {
        self.start == other.start
            && self.id == other.id
            && self.length == other.length
            && self.filters == other.filters
            && self.reader.pdf.crypt == other.reader.pdf.crypt
    }

    /// The data in clear with its filters undone up to one that rades cannot undo, and that
    /// one and those after it.
    fn undo(&self) -> Result<(&[Filter], Cow<'p, [u8]>), PdfError> {
        let budget = &self.reader.budget;
        let mut parser = Parser::new(self.reader.pdf.bytes, self.start);
        let data = stream::read(&mut parser, self.length.as_ref());
        budget.spend(parser.scanned(self.start))?;
        let data = data?;
        let own_crypt = matches!(
            self.filters.first(),
            Some(Filter { name: Object::Name(name), .. }) if name == b"Crypt"
        );
        let crypt = self.reader.pdf.crypt.as_ref();
        let crypt = crypt.filter(|crypt| !own_crypt && !crypt.leaves_clear(self.dict));
        // Data that cannot be decrypted is compared as it is written.
        let mut data = crypt
            .and_then(|crypt| crypt.decrypt_stream(data, self.id).ok())
            .unwrap_or(Cow::Borrowed(data));
        for (undone, Filter { name, parms }) in self.filters.iter().enumerate() {
            match stream::undo(name, parms, &data, budget) {
                Ok(plain) => data = Cow::Owned(plain),
                Err(error @ PdfError::Limit(_)) => return Err(error),
                Err(_) => return Ok((&self.filters[undone..], data)),
            }
        }
        Ok((&[], data))
    }
}

/// The filters of a stream, with their numbers in place but the other objects by reference.
fn filters(reader: &Reader<'_>, dict: &Dict) -> Result<Vec<Filter>, PdfError> {
    let names = reader.lookup(dict, "Filter")?;
    let parms = reader.lookup(dict, "DecodeParms")?;
    let parms = stream::one_or_more(parms.as_deref());
    let names = stream::one_or_more(names.as_deref()).iter().enumerate();
    let filters = names.map(|(i, name)| {
        let parms = parms.get(i).unwrap_or(&Object::Null);
        let mut parms = reader.follow(parms)?.into_owned();
        if let Object::Dict(dict) = &mut parms {
            let entries = std::mem::take(dict).into_entries();
            let entries = entries.map(|(key, value)| {
                let number = match &*reader.follow(&value)? {
                    number @ (Object::Int(_) | Object::Real(_)) => Some(number.clone()),
                    _ => None,
                };
                Ok((key, number.unwrap_or(value)))
            });
            *dict = Dict::new(entries.collect::<Result<_, PdfError>>()?);
        }
        let name = reader.follow(name)?.into_owned();
        Ok(Filter { name, parms })
    });
    filters.collect()
}
