//! The least of ZIP (APPNOTE 6.3.3) that ASiC needs: a whole archive read through its central
//! directory, and written whole.

mod cp437;
mod crc;
mod error;
mod read;
mod write;

pub use error::ZipError;
pub(crate) use read::{escapes, read};
pub(crate) use write::{DosTime, NewEntry, write};

/// Entries an archive may hold.
const MAX_ENTRIES: u64 = 10_000;
/// Uncompressed bytes per compressed byte an archive or an entry may reach once past
/// [`RATIO_FLOOR`].
const MAX_RATIO: u64 = 100;
/// Uncompressed bytes no ratio limits.
const RATIO_FLOOR: u64 = 1 << 20;

/// How an entry's bytes are stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Method {
    Stored,
    Deflate,
}

/// An entry of an archive, inflated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Entry {
    /// UTF-8 if flagged so, code page 437 if not.
    pub(crate) name: String,
    /// Whether the name is flagged as code page 437 and holds a byte at or above 0x80.
    pub(crate) not_utf8: bool,
    pub(crate) compressed: bool,
    /// Whether the local header has an extra field.
    pub(crate) local_extra: bool,
    /// Where its local header starts.
    pub(crate) offset: u64,
    pub(crate) content: Vec<u8>,
}

impl Entry {
    /// An entry made here, with a UTF-8 name.
    pub(crate) fn new(name: String, content: Vec<u8>) -> Self {
        Self {
            name,
            not_utf8: false,
            compressed: false,
            local_extra: false,
            offset: 0,
            content,
        }
    }

    /// Whether this is a directory, a name ending in `/`.
    pub(crate) fn is_directory(&self) -> bool {
        self.name.ends_with('/')
    }
}
