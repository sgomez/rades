//! What an encrypted PDF allows to whoever opens it without the owner's password (ISO 32000-1,
//! table 22).

use super::Document;
use crate::pdf::PdfError;

const MODIFY: i32 = 1 << 3;
const ANNOTATE: i32 = 1 << 5;
const FILL: i32 = 1 << 8;

impl Document<'_> {
    /// An error unless a signature field may be created.
    pub(super) fn check_may_create_field(&self) -> Result<(), PdfError> {
        self.check(
            |bits, _| bits & MODIFY != 0 && bits & ANNOTATE != 0,
            "a new signature field",
        )
    }

    /// An error unless an existing signature field may be filled.
    pub(super) fn check_may_fill(&self) -> Result<(), PdfError> {
        let allowed = |bits, revision| bits & ANNOTATE != 0 || revision > 2 && bits & FILL != 0;
        self.check(allowed, "filling a signature field")
    }

    /// An error unless annotations may be added.
    pub(super) fn check_may_annotate(&self) -> Result<(), PdfError> {
        self.check(|bits, _| bits & ANNOTATE != 0, "copies of the stamp")
    }

    fn check(
        &self,
        allowed: impl Fn(i32, i64) -> bool,
        what: &'static str,
    ) -> Result<(), PdfError> {
        match &self.pdf.crypt {
            Some(crypt) if !crypt.owner && !allowed(crypt.permissions, crypt.revision) => {
                Err(PdfError::NotPermitted(what))
            }
            _ => Ok(()),
        }
    }
}
