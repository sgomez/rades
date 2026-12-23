//! Where a value is in a PDF: the object that holds it and the steps from there.

#[cfg(test)]
mod tests;

use super::PdfError;
use super::object::{Id, Object};
use super::reader::Reader;

/// A key of a dictionary or an index of an array.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Step {
    Key(Vec<u8>),
    Index(usize),
}

impl Step {
    pub(super) fn size(&self) -> usize {
        let key = match self {
            Self::Key(key) => key.len(),
            Self::Index(_) => 0,
        };
        size_of::<Self>() + key
    }

    pub(super) fn text(&self) -> String {
        match self {
            Self::Key(key) => String::from_utf8_lossy(key).into_owned(),
            Self::Index(index) => index.to_string(),
        }
    }
}

/// The place of a value: it is the same whatever the path that leads to its object.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Spot {
    /// `None` for what is in no object, as the trailer.
    pub(super) holder: Option<Id>,
    pub(super) steps: Vec<Step>,
}

impl Spot {
    /// The entry `key` of the dictionary that is the object `id`.
    pub(crate) fn entry(id: Id, key: &str) -> Self {
        Self::of(id).then(Step::Key(key.as_bytes().to_vec()))
    }

    /// Whether it is `other` or something in it.
    pub(crate) fn is_in(&self, other: &Self) -> bool {
        self.holder == other.holder && self.steps.starts_with(&other.steps)
    }

    fn of(id: Id) -> Self {
        Self {
            holder: Some(id),
            steps: Vec::new(),
        }
    }

    fn then(&self, step: Step) -> Self {
        let mut spot = self.clone();
        spot.steps.push(step);
        spot
    }
}

/// A value of a PDF and its spot.
pub(crate) struct Cursor {
    spot: Spot,
    object: Object,
}

impl Cursor {
    pub(crate) fn catalog(reader: &Reader<'_>) -> Result<Self, PdfError> {
        let root = reader.pdf.trailer.get("Root")?;
        let root = root.ok_or(PdfError::MissingEntry("/Root"))?;
        let trailer = Spot {
            holder: None,
            steps: vec![Step::Key(b"Root".to_vec())],
        };
        Self::at(reader, trailer, root)
    }

    pub(crate) fn object(reader: &Reader<'_>, id: Id) -> Result<Self, PdfError> {
        Self::at(reader, Spot::of(id), &Object::Ref(id))
    }

    fn at(reader: &Reader<'_>, spot: Spot, value: &Object) -> Result<Self, PdfError> {
        let spot = match value {
            Object::Ref(id) => Spot::of(*id),
            _ => spot,
        };
        let object = reader.follow(value)?.into_owned();
        Ok(Self { spot, object })
    }

    /// The spot of `key`, whether the dictionary has it or not.
    pub(crate) fn entry(&self, key: &str) -> Spot {
        self.spot.then(Step::Key(key.as_bytes().to_vec()))
    }

    /// The value of `key`; `None` if there is none or this is not a dictionary.
    pub(crate) fn child(&self, reader: &Reader<'_>, key: &str) -> Result<Option<Self>, PdfError> {
        let Object::Dict(dict) = &self.object else {
            return Ok(None);
        };
        let value = dict.get(key)?;
        let child = value.map(|value| Self::at(reader, self.entry(key), value));
        Ok(child
            .transpose()?
            .filter(|child| child.object != Object::Null))
    }

    /// The items that refer to an object, none if this is not an array.
    pub(crate) fn references(&self) -> impl Iterator<Item = (Spot, Id)> {
        let items = match &self.object {
            Object::Array(items) => items.as_slice(),
            _ => &[],
        };
        let items = items.iter().enumerate();
        items.filter_map(|(index, item)| match item {
            Object::Ref(id) => Some((self.spot.then(Step::Index(index)), *id)),
            _ => None,
        })
    }

    pub(crate) fn spot(&self) -> &Spot {
        &self.spot
    }

    /// The object it is, if it is one of its own.
    pub(crate) fn id(&self) -> Option<Id> {
        self.spot.holder.filter(|_| self.spot.steps.is_empty())
    }

    pub(crate) fn value(&self) -> &Object {
        &self.object
    }
}
