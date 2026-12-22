//! `PAdES` signatures (EN 319 142-1) in PDF files (ISO 32000-1).

mod certification;
mod content;
mod content_time_stamp;
mod document_time_stamp;
mod existing_field;
mod extensions;
mod fields;
mod lock;
mod new_field;
mod options;
mod pages;
mod pdfa;
mod permissions;
mod reference;
mod revisions;
mod seed;
mod sign;
mod signature_time_stamp;
mod stamp;
mod stamp_check;
#[cfg(test)]
mod tests;
mod validate;

pub use crate::pdf::{PdfError, PdfVersion};
pub use certification::CertificationLevel;
pub use content::SignatureContent;
pub use document_time_stamp::PendingDocumentTimeStamp;
pub use fields::{FieldSignature, SignatureField, SignatureKind};
pub use options::Options;
pub use pages::{FieldPosition, Page, Rect};
pub use pdfa::PdfA;
pub use permissions::Permissions;
pub use revisions::{Change, Edit, Revision, Routine};
pub use sign::PendingSignature;
pub use stamp::{Font, Place, Stamp, StampWarning};

use std::collections::HashSet;

use crate::Error;
use crate::pdf::{Id, Pdf};

/// An open PDF: its facts, never whether its signatures are valid.
///
/// The whole file stays in memory: rades borrows its bytes.
pub struct Document<'a> {
    pdf: Pdf<'a>,
    fields: Vec<SignatureField>,
    /// The full names of all the fields of the form, signature fields or not.
    names: HashSet<String>,
    /// The objects that hold the `/Kids` of a field, which no annotation of rades may enter.
    kids: HashSet<Id>,
    /// Those of `/Perms` and of each signature, in this order.
    certifications: Vec<CertificationLevel>,
    xfa: bool,
    validation_data: bool,
    pages: Result<Vec<Page>, PdfError>,
    /// What opened the PDF, to open again what a time stamp makes of it.
    password: Option<Password>,
}

/// A password that never shows in a `Debug` output.
struct Password(String);

impl std::fmt::Debug for Password {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Password(..)")
    }
}

impl<'a> Document<'a> {
    /// Reads the structure of a PDF and its signature fields.
    ///
    /// A damaged file is refused, never repaired.
    ///
    /// # Errors
    /// [`Error::Pdf`] if the file is damaged or hostile, with [`PdfError::PasswordNeeded`] if it is
    /// encrypted and the empty password does not open it, and with
    /// [`PdfError::UnsupportedEncryption`] if it is encrypted in another way than RC4, AES-128
    /// or AES-256 at revision 6, with passwords.
    pub fn open(bytes: &'a [u8]) -> Result<Self, Error> {
        Self::read(bytes, None)
    }

    /// [`Document::open`] for an encrypted PDF, with the password of its user or of its owner. One
    /// for a PDF that is not encrypted is not used.
    ///
    /// Up to revision 4 a password is read in `PDFDocEncoding`, and one with characters that it
    /// lacks opens nothing. At revision 6 (AES-256) it is read in UTF-8, cut to 127 bytes, but
    /// without the `SASLprep` that ISO 32000-2 asks for. A password that it would change may not
    /// open the file: one with `ª`, `º`, ligatures, full-width letters, accents apart from their
    /// letter or spaces that are not the ordinary one. Letters such as `ñ` and `á` are not changed.
    ///
    /// # Errors
    /// Those of [`Document::open`], but with [`PdfError::WrongPassword`] if neither the user nor the
    /// owner has this password.
    pub fn open_with_password(bytes: &'a [u8], password: &str) -> Result<Self, Error> {
        Self::read(bytes, Some(password))
    }

    fn read(bytes: &'a [u8], password: Option<&str>) -> Result<Self, Error> {
        let pdf = Pdf::open(bytes, password)?;
        let form = fields::read(&pdf, pdf.reader())?;
        let reader = pdf.reader();
        let in_perms = certification::of_catalog(&reader, &pdf.catalog)?;
        let signatures = form.fields.iter().filter_map(SignatureField::signature);
        let in_signatures = signatures.filter_map(FieldSignature::certification);
        let certifications = in_perms.into_iter().chain(in_signatures).collect();
        let validation_data = reader.lookup(&pdf.catalog, "DSS")?.is_some();
        let tree = pages::read(&reader, &pdf.catalog);
        let mut fields = form.fields;
        for field in &mut fields {
            field.place(&tree);
        }
        let pages = pages::public(&tree);
        Ok(Self {
            pdf,
            fields,
            pages,
            names: form.names,
            kids: form.kids,
            certifications,
            xfa: form.xfa,
            validation_data,
            password: password.map(|password| Password(password.to_owned())),
        })
    }

    /// The version of PDF: the higher of the header's and the catalog's.
    #[must_use]
    pub fn version(&self) -> PdfVersion {
        self.pdf.version
    }

    /// Opens `bytes` again, as this PDF was opened.
    fn reopen<'b>(&self, bytes: &'b [u8]) -> Result<Document<'b>, Error> {
        Document::read(
            bytes,
            self.password.as_ref().map(|password| password.0.as_str()),
        )
    }

    /// The part and level of PDF/A that the XMP metadata of the catalog declares, or `None`; an
    /// encrypted PDF has none, since PDF/A forbids encryption.
    ///
    /// # Errors
    /// [`PdfError`] if the metadata cannot be read: that does not stop the PDF from opening or
    /// signing.
    pub fn pdfa(&self) -> Result<Option<PdfA>, PdfError> {
        pdfa::read(&self.pdf)
    }

    /// Whether the PDF is encrypted, also if it opens without a password.
    #[must_use]
    pub fn is_encrypted(&self) -> bool {
        self.pdf.is_encrypted()
    }

    /// The signature fields, signed and empty, in the order of the form.
    #[must_use]
    pub fn signature_fields(&self) -> &[SignatureField] {
        &self.fields
    }

    /// The pages in order, each with what is seen of it and its rotation.
    ///
    /// # Errors
    /// [`PdfError`] if a box, a `/Rotate` or the page tree is damaged: that does not stop the PDF
    /// from opening.
    pub fn pages(&self) -> Result<&[Page], &PdfError> {
        self.pages.as_deref()
    }

    /// What the certification of the PDF allows after it, from `/Perms` or the `/Reference` of a
    /// signature; `None` if it is not certified.
    #[must_use]
    pub fn certification(&self) -> Option<CertificationLevel> {
        self.certifications.first().copied()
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
