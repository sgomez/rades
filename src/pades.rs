//! `PAdES` signatures (EN 319 142-1) in PDF files (ISO 32000-1).

mod fields;

pub use crate::pdf::{PdfError, PdfVersion};
pub use fields::{FieldSignature, SignatureField, SignatureKind};

use crate::Error;
use crate::pdf::Pdf;

/// An open PDF: its facts, never whether its signatures are valid.
///
/// The whole file stays in memory: rades borrows its bytes.
pub struct Document<'a> {
    pdf: Pdf<'a>,
    fields: Vec<SignatureField>,
}

impl<'a> Document<'a> {
    /// Reads the structure of a PDF and its signature fields.
    ///
    /// A damaged file is refused, never repaired.
    ///
    /// # Errors
    /// [`Error::Pdf`] if the file is damaged, encrypted, hostile or needs cross-reference streams.
    pub fn open(bytes: &'a [u8]) -> Result<Self, Error> {
        let pdf = Pdf::open(bytes)?;
        let fields = fields::read(&pdf)?;
        Ok(Self { pdf, fields })
    }

    /// The version of PDF: the higher of the header's and the catalog's.
    #[must_use]
    pub fn version(&self) -> PdfVersion {
        self.pdf.version
    }

    /// The signature fields, signed and empty, in the order of the form.
    #[must_use]
    pub fn signature_fields(&self) -> &[SignatureField] {
        &self.fields
    }
}
