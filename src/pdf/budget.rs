//! How much of a file one operation may read, so that shared objects cannot multiply the work.

use std::cell::Cell;

use super::PdfError;

const MAX_READ: usize = 64 << 20;

#[derive(Default)]
pub(crate) struct Budget(Cell<usize>);

impl Budget {
    pub(crate) fn spend(&self, bytes: usize) -> Result<(), PdfError> {
        let spent = self.0.get().saturating_add(bytes);
        self.0.set(spent);
        if spent > MAX_READ {
            return Err(PdfError::Limit("the bytes read from objects"));
        }
        Ok(())
    }
}
