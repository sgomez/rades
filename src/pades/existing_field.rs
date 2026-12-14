//! Signing a signature field that the PDF already has (ISO 32000-1, section 12.7.4.5).

use super::fields::SignatureField;
use super::lock::Lock;
use super::seed::{self, Signature};
use super::stamp::{Drawn, Stamp};
use super::{Document, new_field};
use crate::pdf::{self, Dict, Id, Object, PdfError, Update};

/// An existing empty field that may be signed.
pub(super) struct Target<'d> {
    pub(super) field: &'d SignatureField,
    id: Id,
    dict: Dict,
    lock: Option<Lock>,
}

impl Target<'_> {
    /// The widget, which may be the field itself, and its appearances.
    pub(super) fn widget(&self, update: &Update<'_>) -> Result<(Id, Dict, Dict), PdfError> {
        let id = self.field.widget()?;
        let widget = if id == self.id {
            self.dict.clone()
        } else {
            match update.locate(&Object::Ref(id))?.1 {
                Object::Dict(kid) => kid,
                _ => return Err(PdfError::InvalidEntry("a widget")),
            }
        };
        let states = match widget.get("AP")? {
            Some(states) => update.locate(states)?.1,
            None => Object::Null,
        };
        match states {
            Object::Null => Ok((id, widget, Dict::default())),
            Object::Dict(states) => Ok((id, widget, states)),
            _ => Err(PdfError::InvalidEntry("/AP")),
        }
    }
}

impl Document<'_> {
    /// The empty field named `name`, if its seed values and the locks allow a signature like
    /// `seed`, or any signature if there is none.
    pub(super) fn target(
        &self,
        update: &Update<'_>,
        name: &str,
        seed: Option<&Signature<'_>>,
    ) -> Result<Target<'_>, PdfError> {
        let field = self.empty_field(name)?;
        self.check_locks(name)?;
        let id = field
            .object()
            .ok_or_else(|| PdfError::DirectField(name.to_owned()))?;
        let Object::Dict(dict) = update.locate(&Object::Ref(id))?.1 else {
            return Err(PdfError::InvalidEntry("a field"));
        };
        let reader = self.pdf.reader();
        seed::check(&reader, &dict, seed)?;
        let lock = Lock::of_field(&reader, &dict)?;
        Ok(Target {
            field,
            id,
            dict,
            lock,
        })
    }

    /// Puts `signature` in the field, which keeps all it had, and gives its lock.
    pub(super) fn sign_existing(
        &self,
        update: &mut Update<'_>,
        mut target: Target<'_>,
        signature: Id,
        stamp: Option<&Stamp>,
    ) -> Result<Option<Lock>, PdfError> {
        if let Some(stamp) = stamp {
            let pages = pdf::pages(&self.pdf.reader(), &self.pdf.catalog)?;
            update.split_shared_arrays(&pages)?;
            let (Drawn { appearance, .. }, copies) =
                stamp.draw(update, &pages, Some(target.field))?;
            let (id, mut widget, mut states) = target.widget(update)?;
            states.set("N", Object::Ref(appearance));
            widget.set("AP", Object::Dict(states));
            if id == target.id {
                target.dict = widget;
            } else {
                update.put(id, Object::Dict(widget));
            }
            new_field::add_copies(update, copies)?;
        }
        target.dict.set("V", Object::Ref(signature));
        update.put(target.id, Object::Dict(target.dict));
        new_field::mark_signed(update, None)?;
        Ok(target.lock)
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
