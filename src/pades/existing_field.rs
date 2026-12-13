//! Signing a signature field that the PDF already has (ISO 32000-1, section 12.7.4.5).

use super::fields::SignatureField;
use super::lock::Lock;
use super::seed::{self, Signature};
use super::{Document, new_field};
use crate::pdf::{Id, Object, PdfError, Update};

impl Document<'_> {
    /// Puts `signature` in the empty field named `name`, which keeps all it had, and
    /// gives its lock.
    pub(super) fn sign_existing(
        &self,
        update: &mut Update<'_>,
        name: &str,
        signature: Id,
        seed: &Signature<'_>,
    ) -> Result<Option<Lock>, PdfError> {
        let field = self.empty_field(name)?;
        self.check_locks(name)?;
        let id = field
            .object()
            .ok_or_else(|| PdfError::DirectField(name.to_owned()))?;
        let Object::Dict(mut dict) = update.locate(&Object::Ref(id))?.1 else {
            return Err(PdfError::InvalidEntry("a field"));
        };
        let reader = self.pdf.reader();
        seed::check(&reader, &dict, seed)?;
        let lock = Lock::of_field(&reader, &dict)?;
        dict.set("V", Object::Ref(signature));
        update.put(id, Object::Dict(dict));
        new_field::mark_signed(update, None)?;
        Ok(lock)
    }

    fn empty_field(&self, name: &str) -> Result<&SignatureField, PdfError> {
        let field = self.named_field(name)?;
        if field.signature().is_some() {
            return Err(PdfError::FieldAlreadySigned(name.to_owned()));
        }
        Ok(field)
    }

    /// The signature field with this full name, signed or empty.
    pub(super) fn named_field(&self, name: &str) -> Result<&SignatureField, PdfError> {
        let found = self.fields.iter().find(|field| field.name() == name);
        found.ok_or_else(|| {
            let error = if self.names.contains(name) {
                PdfError::NotASignatureField
            } else {
                PdfError::FieldNotFound
            };
            error(name.to_owned())
        })
    }
}
