//! How much work the references of one document may take, so that they cannot multiply its size.

use std::cell::Cell;

use super::tree::Document;
use super::unevaluable::Unevaluable;

/// Octets read whatever the size of the document, enough for a hundred co-signatures of a large one.
const BASE: usize = 1 << 30;
/// Times that the document may be read besides.
const TIMES: usize = 64;

/// The octets that what is left to evaluate may still read.
#[derive(Debug)]
pub(crate) struct Budget(Cell<usize>);

impl Budget {
    pub(crate) fn of(document: &Document) -> Self {
        let read = document.bytes.len().saturating_mul(TIMES);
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
