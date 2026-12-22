//! The report of a PDF.

use super::{Finding, SignatureReport, TimeStampReport};

/// What validation found in a PDF, each signature and document time stamp with the full name of
/// its field; it never says that one is valid (ADR-0008).
///
/// A field whose `/Contents` are empty, or no CMS and no document time stamp, is in neither list:
/// [`FieldSignature::content`](crate::pades::FieldSignature::content) says why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocumentReport {
    pub(crate) signatures: Vec<(String, SignatureReport)>,
    pub(crate) document_time_stamps: Vec<(String, TimeStampReport)>,
}

impl DocumentReport {
    /// The signatures, in the order of the form.
    #[must_use]
    pub fn signatures(&self) -> &[(String, SignatureReport)] {
        &self.signatures
    }

    /// The document time stamps, in the order of the form.
    #[must_use]
    pub fn document_time_stamps(&self) -> &[(String, TimeStampReport)] {
        &self.document_time_stamps
    }

    /// The findings about the whole document: none yet.
    #[must_use]
    pub fn findings(&self) -> &[Finding] {
        &[]
    }
}
