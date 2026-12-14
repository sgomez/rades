//! Signing a signature field that the PDF already has (ISO 32000-1, section 12.7.4.5).

use super::fields::SignatureField;
use super::lock::Lock;
use super::seed::{self, Signature};
use super::stamp::{Drawn, Stamp};
use super::{Document, new_field};
use crate::pdf::{self, Dict, Id, Object, PdfError, Reader, Update};

/// Makes `appearance` the normal appearance of the widget, which keeps its other appearances.
fn set_appearance(reader: &Reader<'_>, widget: &mut Dict, appearance: Id) -> Result<(), PdfError> {
    let mut states = match reader.lookup(widget, "AP")?.as_deref() {
        None | Some(Object::Null) => Dict::default(),
        Some(Object::Dict(states)) => states.clone(),
        Some(_) => return Err(PdfError::InvalidEntry("/AP")),
    };
    states.set("N", Object::Ref(appearance));
    widget.set("AP", Object::Dict(states));
    Ok(())
}

impl Document<'_> {
    /// Puts `signature` in the empty field named `name`, which keeps all it had, and
    /// gives its lock.
    pub(super) fn sign_existing(
        &self,
        update: &mut Update<'_>,
        name: &str,
        signature: Id,
        seed: &Signature<'_>,
        stamp: Option<&Stamp>,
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
        if let Some(stamp) = stamp {
            let pages = pdf::pages(&reader, &self.pdf.catalog)?;
            let (Drawn { appearance, .. }, copies) = stamp.draw_in(update, &pages, field)?;
            let widget = field.widget()?;
            if widget == id {
                set_appearance(&reader, &mut dict, appearance)?;
            } else {
                let Object::Dict(mut kid) = update.locate(&Object::Ref(widget))?.1 else {
                    return Err(PdfError::InvalidEntry("a widget"));
                };
                set_appearance(&reader, &mut kid, appearance)?;
                update.put(widget, Object::Dict(kid));
            }
            new_field::add_copies(update, copies)?;
        }
        dict.set("V", Object::Ref(signature));
        update.put(id, Object::Dict(dict));
        new_field::mark_signed(update, None)?;
        Ok(lock)
    }

    pub(super) fn empty_field(&self, name: &str) -> Result<&SignatureField, PdfError> {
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
