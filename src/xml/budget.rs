//! How much work the references of one document may take, so that they cannot multiply its size.

use std::cell::Cell;

use super::tree::Document;
use super::unevaluable::Unevaluable;

/// Octets read whatever the size of the document, enough for a hundred co-signatures of a large one.
const BASE: usize = if cfg!(test) { 1 << 16 } else { 1 << 30 };
/// Times that the document, and each one given besides, may be read too.
const TIMES: usize = 64;

/// The octets that what is left to evaluate may still read.
#[derive(Debug)]
pub(crate) struct Budget(Cell<usize>);

impl Budget {
    /// That of `document`, whose references may name others of `given` octets in all.
    pub(crate) fn of(document: &Document, given: usize) -> Self {
        let read = document.bytes.len().saturating_add(given);
        let read = read.saturating_mul(TIMES);
        Self(Cell::new(read.saturating_add(BASE)))
    }

    #[cfg(test)]
    pub(super) fn octets(octets: usize) -> Self {
        Self(Cell::new(octets))
    }

    pub(super) fn unlimited() -> Self {
        Self(Cell::new(usize::MAX))
    }

    /// Takes `octets`, or nothing if fewer are left.
    pub(crate) fn spend(&self, octets: usize) -> Result<(), Unevaluable> {
        let left = self.0.get().checked_sub(octets);
        self.0.set(left.ok_or(Unevaluable::WorkLimit)?);
        Ok(())
    }
}
