//! How much work the references of some documents may take, so that they cannot multiply their size.

use std::cell::Cell;

use super::unevaluable::Unevaluable;

/// Octets read whatever the size of the documents, enough for a hundred co-signatures of a large one.
const BASE: usize = if cfg!(test) { 1 << 16 } else { 1 << 30 };
/// Times that each document, signed or given besides, may be read too.
const TIMES: usize = 64;

/// The octets that what is left to evaluate may still read.
#[derive(Debug)]
pub(crate) struct Budget(Cell<usize>);

impl Budget {
    /// That of documents of `size` octets in all.
    pub(crate) fn of(size: usize) -> Self {
        let read = size.saturating_mul(TIMES);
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
