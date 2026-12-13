//! The least of PDF (ISO 32000-1) that signing needs: read a whole file, append to it (ADR-0003).

mod budget;
mod error;
mod object;
mod pages;
mod parser;
mod reader;
mod text;
mod update;
mod version;
mod write;
mod xref;

pub use error::PdfError;
pub(crate) use object::{Dict, Id, Object};
pub(crate) use reader::{Pdf, Reader};
pub(crate) use text::{decode_text, encode_text};
pub(crate) use update::{Revision, Update};
pub use version::PdfVersion;

/// Levels of arrays and dictionaries, of references and of the field tree.
pub(crate) const MAX_NESTING: usize = 64;
