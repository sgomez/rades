//! How much of a file one operation may read, so that shared objects cannot multiply the work.

#[cfg(test)]
mod tests;

use std::cell::Cell;

use super::PdfError;

const MAX_READ: usize = 64 << 20;

/// The decompressed size of one stream, and of all the streams that one operation reads.
const MAX_STREAM: usize = 16 << 20;
const MAX_STREAMS: usize = 64 << 20;

#[derive(Default)]
pub(crate) struct Budget {
    read: Cell<usize>,
    decompressed: Cell<usize>,
    /// Whether tables count too: the length of the file bounds them only if it is read once.
    tables: bool,
}

impl Budget {
    /// For an operation that opens the file many times.
    pub(crate) fn for_many_openings() -> Self {
        Self {
            tables: true,
            ..Self::default()
        }
    }

    pub(super) fn spend_table(&self, bytes: usize) -> Result<(), PdfError> {
        self.spend(if self.tables { bytes } else { 0 })
    }

    pub(crate) fn spend(&self, bytes: usize) -> Result<(), PdfError> {
        let spent = self.read.get().saturating_add(bytes);
        self.read.set(spent);
        if spent > MAX_READ {
            return Err(PdfError::Limit("the bytes read from objects"));
        }
        Ok(())
    }

    /// How large the next stream may be once decompressed, and the error if it is larger.
    pub(super) fn decompression(&self) -> (usize, PdfError) {
        let left = MAX_STREAMS.saturating_sub(self.decompressed.get());
        if left < MAX_STREAM {
            let total = PdfError::Limit("the decompressed size of all streams");
            (left, total)
        } else {
            let one = PdfError::Limit("the decompressed size of a stream");
            (MAX_STREAM, one)
        }
    }

    pub(super) fn decompressed(&self, bytes: usize) {
        self.decompressed.set(self.decompressed.get() + bytes);
    }
}
