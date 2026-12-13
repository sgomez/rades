//! The least of ISO 32000-1 that signing needs: read a whole file, append a revision (ADR-0003).

pub(crate) mod object;
mod read;
mod stream;
mod update;

use std::fmt;

pub(crate) use object::{Dict, Id, Object};
pub(crate) use read::{Pdf, Section};
pub(crate) use update::{Gap, Update, fill};

/// Why a PDF cannot be read or signed.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PdfError {
    /// There is no `%PDF-` header.
    NotPdf,
    /// The file does not end in `%%EOF`.
    NoEndOfFile,
    /// There is no `startxref` before the end, or it points nowhere.
    BadStartXref,
    /// Something else was expected at this offset.
    Syntax {
        /// Where.
        offset: usize,
        /// What was expected.
        expected: String,
    },
    /// The object is not where the cross-reference section says.
    Misplaced {
        /// The object number.
        object: u32,
    },
    /// The cross-reference sections point back to one already read.
    XrefLoop,
    /// A stream that has to be read uses this filter.
    UnsupportedFilter(String),
    /// A stream does not decompress or its length is wrong.
    BadStream(String),
    /// The file exceeds an internal limit.
    Limit(&'static str),
    /// A required entry is missing or has another type.
    Missing(&'static str),
    /// The file is encrypted.
    Encrypted,
    /// No signature field has this name.
    NoField(String),
    /// The field exists or is already signed.
    FieldTaken(String),
    /// An earlier signature or the field itself does not allow the operation.
    Forbidden(&'static str),
    /// The signature or token does not fit in its reserved space.
    NoRoom {
        /// The bytes it needs.
        needed: usize,
        /// The bytes reserved.
        reserved: usize,
    },
}

impl fmt::Display for PdfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotPdf => f.write_str("not a pdf"),
            Self::NoEndOfFile => f.write_str("pdf does not end in %%EOF"),
            Self::BadStartXref => f.write_str("startxref is missing or points nowhere"),
            Self::Syntax { offset, expected } => {
                write!(f, "expected {expected} at offset {offset}")
            }
            Self::Misplaced { object } => write!(f, "object {object} is not at its offset"),
            Self::XrefLoop => f.write_str("cross-reference sections form a loop"),
            Self::UnsupportedFilter(name) => write!(f, "unsupported stream filter {name}"),
            Self::BadStream(reason) => write!(f, "malformed stream: {reason}"),
            Self::Limit(what) => write!(f, "pdf exceeds the limit of {what}"),
            Self::Missing(what) => write!(f, "missing or malformed {what}"),
            Self::Encrypted => f.write_str("encrypted pdf"),
            Self::NoField(name) => write!(f, "no signature field {name}"),
            Self::FieldTaken(name) => write!(f, "signature field {name} exists or is signed"),
            Self::Forbidden(reason) => f.write_str(reason),
            Self::NoRoom { needed, reserved } => {
                write!(f, "needs {needed} bytes, {reserved} are reserved")
            }
        }
    }
}
