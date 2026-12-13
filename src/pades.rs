//! `PAdES` signatures (EN 319 142-1) in PDF files (ISO 32000-1).

mod certification;
mod content;
mod fields;

pub use crate::pdf::{PdfError, PdfVersion};
pub use certification::CertificationLevel;
pub use content::SignatureContent;
pub use fields::{FieldSignature, SignatureField, SignatureKind};

use crate::Error;
use crate::pdf::Pdf;

/// An open PDF: its facts, never whether its signatures are valid.
///
/// The whole file stays in memory: rades borrows its bytes.
pub struct Document<'a> {
    pdf: Pdf<'a>,
    fields: Vec<SignatureField>,
    certification: Option<CertificationLevel>,
    xfa: bool,
    validation_data: bool,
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
        let form = fields::read(&pdf)?;
        let reader = pdf.reader();
        let certification = match certification::of_catalog(&reader, &pdf.catalog)? {
            Some(level) => Some(level),
            None => form
                .fields
                .iter()
                .filter_map(|field| field.signature()?.certification())
                .next(),
        };
        let validation_data = reader.lookup(&pdf.catalog, "DSS")?.is_some();
        Ok(Self {
            pdf,
            fields: form.fields,
            certification,
            xfa: form.xfa,
            validation_data,
        })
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

    /// What the certification of the PDF allows after it, from `/Perms` or the `/Reference` of a
    /// signature; `None` if it is not certified.
    #[must_use]
    pub fn certification(&self) -> Option<CertificationLevel> {
        self.certification
    }

    /// Whether the form has an `/XFA`, which a viewer may show instead of the page.
    #[must_use]
    pub fn has_xfa(&self) -> bool {
        self.xfa
    }

    /// Whether the catalog has a `/DSS` with validation data.
    #[must_use]
    pub fn has_validation_data(&self) -> bool {
        self.validation_data
    }
}
