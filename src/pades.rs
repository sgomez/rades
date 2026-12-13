//! PAdES baseline signatures (EN 319 142-1) over PDF files (ISO 32000-1).

mod inspect;
mod sign;
mod time_stamp;

pub use crate::pdf::PdfError;
pub use inspect::{SignatureField, SignedField};
pub use sign::{Certification, Options, PendingSignature};
pub use time_stamp::PendingDocumentTimeStamp;

use crate::Error;
use crate::pdf::{Pdf, Section};

/// A PDF open to look at its signatures and to sign it.
pub struct Document<'a> {
    pdf: Pdf<'a>,
    fields: Vec<SignatureField>,
}

impl<'a> Document<'a> {
    /// Reads the structure of a PDF and its signature fields.
    ///
    /// # Errors
    /// [`Error::Pdf`] if it is damaged, encrypted or not a PDF.
    pub fn open(bytes: &'a [u8]) -> Result<Self, Error> {
        let pdf = Pdf::open(bytes)?;
        pdf.first_page()?;
        let fields = inspect::signature_fields(&pdf)?;
        Ok(Self { pdf, fields })
    }

    /// The signature fields, empty or not.
    #[must_use]
    pub fn fields(&self) -> &[SignatureField] {
        &self.fields
    }

    /// Sections, decompressed bytes in total and in the largest stream, and objects, for the trial.
    #[must_use]
    pub fn figures(&self) -> [usize; 4] {
        let [total, largest, objects] = self.pdf.figures();
        [self.pdf.sections, total, largest, objects]
    }

    /// What the cross-reference sections look like, for the trial.
    #[must_use]
    pub fn structure(&self) -> &'static str {
        match (self.pdf.hybrid, self.pdf.section) {
            (true, _) => "hybrid",
            (_, Section::Table) => "table",
            (_, Section::Stream) => "stream",
        }
    }

    fn signed(&self) -> impl Iterator<Item = &SignedField> {
        self.fields.iter().filter_map(SignatureField::signed)
    }
}
