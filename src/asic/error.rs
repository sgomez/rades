//! Why a container cannot be opened.

use std::fmt;

/// Why rades could not open a container.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AsicError {
    /// An `OpenDocument` file, which is not ASiC.
    OpenDocument,
}

impl fmt::Display for AsicError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OpenDocument => f.write_str("an opendocument file is not an asic container"),
        }
    }
}

impl std::error::Error for AsicError {}
