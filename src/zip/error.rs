//! Why an archive could not be read.

use std::fmt;

/// Why rades could not read the ZIP of a container.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ZipError {
    /// No end of central directory record whose central directory ends where it starts.
    NoEndRecord,
    /// A record runs past the end of the file or is not where it is said to be.
    Truncated {
        /// The byte where the record starts.
        offset: u64,
    },
    /// The archive spans several disks.
    SeveralDisks,
    /// More entries than rades reads.
    TooManyEntries,
    /// The entries inflate to more bytes than rades allows per compressed byte.
    CompressionRatio,
    /// The name of an entry is flagged UTF-8 and is not.
    InvalidName,
    /// A name is absolute or climbs out of the archive with `..`.
    EscapingName {
        /// The name.
        name: String,
    },
    /// Two entries have the same name.
    RepeatedName {
        /// The name.
        name: String,
    },
    /// An entry is encrypted.
    Encrypted {
        /// The entry.
        name: String,
    },
    /// An entry is compressed with a method other than stored or deflate.
    UnsupportedMethod {
        /// The entry.
        name: String,
        /// The method number.
        method: u16,
    },
    /// The local header of an entry does not match its central directory record.
    HeaderMismatch {
        /// The entry.
        name: String,
    },
    /// Bytes of the file belong to two records.
    Overlap {
        /// The first byte claimed twice.
        offset: u64,
    },
    /// Bytes of the file belong to no record.
    Uncovered {
        /// The first such byte.
        offset: u64,
    },
    /// An entry's data does not match its size.
    BadData {
        /// The entry.
        name: String,
    },
    /// An entry's CRC-32 is not that of its bytes.
    BadCrc {
        /// The entry.
        name: String,
    },
    /// A name is longer than a ZIP header holds.
    NameTooLong {
        /// The name.
        name: String,
    },
    /// An entry copied would start past what its central record addresses without ZIP64.
    OffsetTooLarge {
        /// The entry.
        name: String,
    },
}

impl fmt::Display for ZipError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoEndRecord => f.write_str("no end of central directory record fits the file"),
            Self::Truncated { offset } => write!(f, "truncated zip record at byte {offset}"),
            Self::SeveralDisks => f.write_str("the zip spans several disks"),
            Self::TooManyEntries => f.write_str("the zip has too many entries"),
            Self::CompressionRatio => f.write_str("the zip exceeds the compression ratio limit"),
            Self::InvalidName => f.write_str("a zip entry name flagged utf-8 is not"),
            Self::EscapingName { name } => write!(f, "zip entry name {name:?} escapes the archive"),
            Self::RepeatedName { name } => write!(f, "zip entry name {name:?} is repeated"),
            Self::Encrypted { name } => write!(f, "zip entry {name:?} is encrypted"),
            Self::UnsupportedMethod { name, method } => {
                write!(f, "zip entry {name:?} uses compression method {method}")
            }
            Self::HeaderMismatch { name } => write!(
                f,
                "zip entry {name:?} has a local header unlike its central record"
            ),
            Self::Overlap { offset } => write!(f, "zip records overlap at byte {offset}"),
            Self::Uncovered { offset } => write!(f, "zip byte {offset} belongs to no record"),
            Self::BadData { name } => write!(f, "zip entry {name:?} data does not match its size"),
            Self::BadCrc { name } => write!(f, "zip entry {name:?} fails its crc-32"),
            Self::NameTooLong { name } => write!(f, "zip entry name {name:?} is too long"),
            Self::OffsetTooLarge { name } => {
                write!(
                    f,
                    "zip entry {name:?} would move past what its record addresses"
                )
            }
        }
    }
}

impl std::error::Error for ZipError {}
