//! PDF objects (ISO 32000-1, section 7.3).

use super::PdfError;

/// An object number and its generation.
pub(crate) type Id = (u32, u16);

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Object {
    Null,
    Bool(bool),
    Int(i64),
    /// A number as written: one with a period, or an integer too large for `Int`.
    Real(Vec<u8>),
    /// The bytes a string stands for, not how it is written.
    Str(Vec<u8>),
    Name(Vec<u8>),
    Array(Vec<Object>),
    Dict(Dict),
    Ref(Id),
    /// Only written: reading one gives its dictionary.
    Stream(Dict, Vec<u8>),
}

/// A dictionary without its null entries, which mean the same as no entry.
#[derive(Debug, Clone, PartialEq, Default)]
pub(crate) struct Dict(Vec<(Vec<u8>, Object)>);

impl Dict {
    pub(super) fn new(mut entries: Vec<(Vec<u8>, Object)>) -> Self {
        entries.retain(|(_, value)| *value != Object::Null);
        Self(entries)
    }

    /// The value of `key`; an error if it has two, since readers disagree on which one counts.
    pub(crate) fn get(&self, key: &str) -> Result<Option<&Object>, PdfError> {
        let mut values = self.0.iter().filter(|(k, _)| k == key.as_bytes());
        let value = values.next().map(|(_, value)| value);
        if values.next().is_some() {
            return Err(PdfError::RepeatedKey(format!("/{key}")));
        }
        Ok(value)
    }

    /// Gives `key` this value, instead of any it had.
    pub(crate) fn set(&mut self, key: &str, value: Object) {
        self.remove(key);
        self.0.push((key.as_bytes().to_vec(), value));
    }

    pub(super) fn remove(&mut self, key: &str) {
        self.0.retain(|(k, _)| k != key.as_bytes());
    }

    pub(crate) fn with(mut self, key: &str, value: Object) -> Self {
        self.set(key, value);
        self
    }

    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }

    /// About how many bytes it takes in memory.
    pub(crate) fn size(&self) -> usize {
        let entries = self.0.iter();
        entries.map(|(key, value)| key.len() + value.size()).sum()
    }

    pub(super) fn into_entries(self) -> impl Iterator<Item = (Vec<u8>, Object)> {
        self.0.into_iter()
    }

    pub(crate) fn entries(&self) -> impl Iterator<Item = &(Vec<u8>, Object)> {
        self.0.iter()
    }
}

/// `number` to four decimals, about what readers keep of one.
pub(crate) fn round(number: f64) -> f64 {
    // Adding zero turns -0 into 0.
    (number * 1e4).round() / 1e4 + 0.0
}

impl Object {
    pub(crate) fn numbers<const N: usize>(numbers: [f64; N]) -> Self {
        let written = |number: f64| Self::Real(round(number).to_string().into_bytes());
        Self::Array(numbers.into_iter().map(written).collect())
    }

    pub(crate) fn name(name: &str) -> Self {
        Self::Name(name.as_bytes().to_vec())
    }

    pub(crate) fn size(&self) -> usize {
        let held = match self {
            Self::Null | Self::Bool(_) | Self::Int(_) | Self::Ref(_) => 0,
            Self::Real(bytes) | Self::Str(bytes) | Self::Name(bytes) => bytes.len(),
            Self::Array(items) => items.iter().map(Self::size).sum(),
            // A stream is never inside another object, so its data is not counted.
            Self::Dict(dict) | Self::Stream(dict, _) => dict.size(),
        };
        size_of::<Self>() + held
    }
}
