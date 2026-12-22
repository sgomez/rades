//! The least of PDF (ISO 32000-1) that signing needs: read a whole file, append to it (ADR-0003).

mod budget;
mod compare;
mod crypt;
mod date;
mod error;
mod object;
mod object_stream;
mod pages;
mod parser;
mod reader;
mod spot;
mod stream;
mod text;
mod update;
mod version;
mod write;
mod xref;

pub(crate) use budget::Budget;
pub(crate) use compare::{
    Difference, Leads, Mark, Marks, Rules, compare, pages as compare_pages, same_values,
};
pub(crate) use crypt::Access;
pub(crate) use date::unix_seconds;
pub use error::PdfError;
pub(crate) use object::{Dict, Id, Object, round};
pub(crate) use pages::{Bounds, Page, all as pages, bounds};
pub(crate) use parser::hex_string;
pub(crate) use reader::{Memory, Pdf, Reader};
pub(crate) use spot::{Cursor, Spot};
pub(crate) use text::{decode_text, encode_text};
pub(crate) use update::{Revision, Update, reserved_space};
pub use version::PdfVersion;
pub(crate) use xref::{blanks_after, revision_end};

/// Levels of arrays and dictionaries, of references and of the field tree.
pub(crate) const MAX_NESTING: usize = 64;
