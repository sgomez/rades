//! Asking what a stamp would show and what signing it would refuse, before any data to sign.

use super::stamp::{Stamp, StampWarning};
use super::{Document, new_field};
use crate::Error;
use crate::pdf::{self, PdfError, Update};

impl Document<'_> {
    /// What would not look as expected if `stamp` signed in the existing empty field `field`, or in
    /// a new one if there is none.
    ///
    /// The warnings never stop a signature: a box is signed as asked, with no clipping and no page
    /// dropped. They are the boxes partly or wholly outside what is seen of their page, the
    /// characters drawn as `?` and the boxes where the text is cut. Text drawn as one of the
    /// letters decomposed from an accent reports the accent as missing.
    ///
    /// # Errors
    /// What phase 1 of [`Document::sign`] refuses for this stamp and field, the same error: the
    /// permissions of the PDF, the earlier signatures that forbid it, the field, the pages and
    /// boxes, and a stamp that cannot be drawn. Of the seed values of the field, the reason, the
    /// digest and the certification that it asks for are left out: they depend on the
    /// [`Options`](super::Options).
    pub fn check_stamp(
        &self,
        stamp: &Stamp,
        field: Option<&str>,
    ) -> Result<Vec<StampWarning>, Error> {
        Ok(self.stamp_warnings(stamp, field)?)
    }

    fn stamp_warnings(
        &self,
        stamp: &Stamp,
        field: Option<&str>,
    ) -> Result<Vec<StampWarning>, PdfError> {
        match field {
            Some(_) => self.check_existing_field()?,
            None => self.check_new_field()?,
        }
        self.check_certification(None)?;
        self.check_lock_permissions()?;
        if stamp.has_copies(field.is_some()) {
            self.check_stamp_copies()?;
        }
        let mut update = Update::new(&self.pdf)?;
        let target = field.map(|name| self.target(&update, name, None));
        let target = target.transpose()?;
        if target.is_none() {
            self.check_locks(&new_field::name(self, None)?)?;
        }
        let pages = pdf::pages(&self.pdf.reader(), &self.pdf.catalog)?;
        let existing = target.as_ref().map(|target| target.field);
        let warnings = stamp.check(&mut update, &pages, existing)?;
        if let Some(target) = target {
            target.widget(&update)?;
        }
        Ok(warnings)
    }
}
