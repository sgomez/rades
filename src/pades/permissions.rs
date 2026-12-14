//! What the permissions of an encrypted PDF let its opener do (ISO 32000-1, Table 22).

use super::Document;
use crate::pdf::{Access, PdfError};

/// The operations that the PDF permits to whoever opened it, from its `/P` or its owner password.
///
/// A PDF that is not encrypted permits all of them, and so does its owner password: no option
/// turns the permissions off.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Permissions {
    /// Signing in a new field, or adding a document time stamp: bits 4 and 6.
    pub new_field: bool,
    /// Signing an existing field, or adding a signature time stamp: bit 6 or 9, and only bit 6 at
    /// revision 2.
    pub existing_field: bool,
    /// Showing a stamp on more pages than that of its signature field, which adds annotations:
    /// bit 6, whatever the field.
    pub stamp_copies: bool,
}

impl From<Access> for Permissions {
    fn from(access: Access) -> Self {
        Self {
            new_field: access.adds_field,
            existing_field: access.signs_field,
            stamp_copies: access.annotates,
        }
    }
}

impl Document<'_> {
    /// What the PDF permits to whoever opened it, the same that phase 1 of signing follows.
    #[must_use]
    pub fn permissions(&self) -> Permissions {
        self.pdf.access().into()
    }

    /// An error if the PDF does not permit signing in a new field.
    pub(super) fn check_new_field(&self) -> Result<(), PdfError> {
        permit(self.pdf.access().adds_field)
    }

    /// An error if the PDF does not permit the annotations that the copies of a stamp are, or if an
    /// earlier signature forbids them.
    pub(super) fn check_stamp_copies(&self) -> Result<(), PdfError> {
        permit(self.pdf.access().annotates)?;
        if self.certification_forbids_annotations() || self.lock_forbids_annotations()? {
            return Err(PdfError::AnnotationsForbidden);
        }
        Ok(())
    }

    /// An error if the PDF does not permit signing an existing field.
    pub(super) fn check_existing_field(&self) -> Result<(), PdfError> {
        permit(self.pdf.access().signs_field)
    }
}

fn permit(allowed: bool) -> Result<(), PdfError> {
    if allowed {
        Ok(())
    } else {
        Err(PdfError::OperationNotPermitted)
    }
}
