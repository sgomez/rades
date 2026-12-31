//! The report of a PDF.

use std::time::Duration;

use super::{Constraints, Missing, MissingMaterial, SignatureReport, TimeStampReport};

/// What validation found in a PDF, each signature and document time stamp with the full name of
/// its field and its own verdict. The PDF has none: which signatures it should have is yours to know
/// (ADR-0008).
///
/// A field whose `/Contents` are empty, or no CMS and no document time stamp, is in neither list:
/// [`FieldSignature::content`](crate::pades::FieldSignature::content) says why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocumentReport {
    pub(crate) signatures: Vec<(String, SignatureReport)>,
    pub(crate) document_time_stamps: Vec<(String, TimeStampReport)>,
    pub(crate) validation_time: Duration,
    pub(crate) constraints: Constraints,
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

    /// The current time of the [`Context`](super::Context) it was validated at, since the Unix
    /// epoch, always by the process for signatures with time (EN 319 102-1, section 5.5).
    #[must_use]
    pub fn validation_time(&self) -> Duration {
        self.validation_time
    }

    /// The constraints of the [`Context`](super::Context) it was validated with.
    #[must_use]
    pub fn constraints(&self) -> Constraints {
        self.constraints
    }

    /// What the caller may fetch to change some verdict, without duplicates: see
    /// [`MissingMaterial`] for the loop. Empty without trust anchors.
    #[must_use]
    pub fn missing(&self) -> Vec<MissingMaterial> {
        let mut missing = Missing::default();
        for (_, signature) in &self.signatures {
            signature.add_missing(&mut missing);
        }
        for (_, stamp) in &self.document_time_stamps {
            stamp.add_missing(&mut missing);
        }
        missing.entries()
    }
}
