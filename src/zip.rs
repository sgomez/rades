//! The least of ZIP (APPNOTE 6.3.3) that ASiC needs: a whole archive read through its central
//! directory, and written whole, copying the entries read.

mod cp437;
mod crc;
mod error;
mod read;
mod write;

#[cfg(test)]
mod tests;

pub use error::ZipError;
pub(crate) use read::{Archive, escapes, read};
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

/// The bytes of an entry read, copied as they are on rewrite.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Raw {
    /// Local header, data and data descriptor.
    pub(crate) local: Vec<u8>,
    /// Its central directory record.
    pub(crate) central: Vec<u8>,
    /// Where in `central` the ZIP64 offset of the local header is, if there.
    pub(crate) zip64_offset: Option<usize>,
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
    /// `None` for an entry made here.
    pub(crate) raw: Option<Raw>,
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
            raw: None,
        }
    }

    /// Whether this is a directory, a name ending in `/`.
    pub(crate) fn is_directory(&self) -> bool {
        self.name.ends_with('/')
    }
}
