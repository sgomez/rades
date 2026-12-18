//! The least of ZIP (APPNOTE 6.3.3) that ASiC needs: read a whole archive, rewrite it.

mod cp437;
mod crc;
mod error;
mod read;
#[cfg(test)]
mod tests;
mod write;

pub use error::ZipError;
pub(crate) use read::read;
pub(crate) use write::{DosTime, write};

/// Entries an archive may hold.
pub(crate) const MAX_ENTRIES: usize = 10_000;
/// Uncompressed bytes per compressed byte an entry may reach once past [`RATIO_FLOOR`].
pub(crate) const MAX_RATIO: u64 = 100;
/// Uncompressed bytes no ratio limits.
pub(crate) const RATIO_FLOOR: u64 = 1 << 20;

/// How an entry's bytes are stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Method {
    Stored,
    Deflate,
}

/// The bytes of an entry read from an archive, copied as they are on rewrite.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Raw {
    /// Local header, data and data descriptor.
    pub(crate) local: Vec<u8>,
    /// Central directory record.
    pub(crate) central: Vec<u8>,
    /// Where in `central` the ZIP64 local header offset is, if there.
    pub(crate) zip64_offset: Option<usize>,
    /// Where the local header was.
    pub(crate) offset: u64,
}

/// An entry of an archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Entry {
    pub(crate) name: String,
    /// Whether the name was flagged UTF-8 (bit 11); code page 437 if not.
    pub(crate) utf8: bool,
    pub(crate) method: Method,
    pub(crate) content: Vec<u8>,
    /// Whether the local header has an extra field.
    pub(crate) local_extra: bool,
    /// When a new entry was made; `None` takes the archive's.
    pub(crate) time: Option<DosTime>,
    /// `None` for an entry made here.
    pub(crate) raw: Option<Raw>,
}

impl Entry {
    /// A new entry, written with `method` on rewrite.
    pub(crate) fn new(name: impl Into<String>, content: Vec<u8>, method: Method) -> Self {
        Self {
            name: name.into(),
            utf8: true,
            method,
            content,
            local_extra: false,
            time: None,
            raw: None,
        }
    }

    /// The date and time of the local header of an entry read.
    pub(crate) fn written_at(&self) -> Option<DosTime> {
        let local = &self.raw.as_ref()?.local;
        Some(DosTime {
            time: u16::from_le_bytes([local[10], local[11]]),
            date: u16::from_le_bytes([local[12], local[13]]),
        })
    }

    /// Whether this is a directory, a name ending in `/`.
    pub(crate) fn is_directory(&self) -> bool {
        self.name.ends_with('/')
    }
}
