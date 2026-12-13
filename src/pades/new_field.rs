//! Adding an invisible signature field to a PDF (ISO 32000-1, sections 12.5.6.19 and 12.7.4.5).

use std::collections::HashSet;

use crate::pdf::{Dict, Id, Object, PdfError, Update, encode_text};

/// The Print and Locked flags of an annotation.
const PRINT_AND_LOCKED: i64 = 4 | 128;
/// `SignaturesExist` and `AppendOnly`.
const SIGNED: i64 = 3;

/// The name for a new field: the one `given`, or the first free `SignatureN`.
pub(super) fn name(used: &HashSet<String>, given: Option<&str>) -> Result<String, PdfError> {
    let Some(name) = given else {
        let names = (1_u64..).map(|n| format!("Signature{n}"));
        let mut free = names.filter(|name| !used.contains(name));
        return free.next().ok_or(PdfError::Limit("the number of fields"));
    };
    if name.is_empty() || name.contains('.') {
        return Err(PdfError::InvalidFieldName(name.to_owned()));
    }
    if used.contains(name) {
        return Err(PdfError::FieldNameInUse(name.to_owned()));
    }
    Ok(name.to_owned())
}

/// Adds to the form and to the first page a field that holds `signature`.
pub(super) fn add(update: &mut Update<'_>, name: &str, signature: Id) -> Result<(), PdfError> {
    let (page_id, mut page) = update.first_page()?;
    let field_id = update.new_id()?;
    let field = Dict::default()
        .with("Type", Object::name("Annot"))
        .with("Subtype", Object::name("Widget"))
        .with("FT", Object::name("Sig"))
        .with("T", Object::Str(encode_text(name)))
        .with("F", Object::Int(PRINT_AND_LOCKED))
        .with("Rect", Object::Array(vec![Object::Int(0); 4]))
        .with("P", Object::Ref(page_id))
        .with("V", Object::Ref(signature));
    update.put(field_id, Object::Dict(field));

    update.append(&mut page, "/Annots", Object::Ref(field_id))?;
    update.put(page_id, Object::Dict(page));
    mark_signed(update, Some(field_id))
}

/// Sets `/SigFlags` in the form, which gets `field` in its `/Fields` if there is one.
pub(super) fn mark_signed(update: &mut Update<'_>, field: Option<Id>) -> Result<(), PdfError> {
    let (catalog_id, mut catalog) = update.catalog()?;
    let (form_id, form) = match catalog.get("AcroForm")? {
        Some(form) => update.locate(form)?,
        None => (None, Object::Null),
    };
    let mut form = match form {
        Object::Null => Dict::default(),
        Object::Dict(form) => form,
        _ => return Err(PdfError::InvalidEntry("/AcroForm")),
    };
    if let Some(field) = field {
        update.append(&mut form, "/Fields", Object::Ref(field))?;
    }
    form.set("SigFlags", Object::Int(SIGNED));
    if let Some(form_id) = form_id {
        update.put(form_id, Object::Dict(form));
    } else {
        catalog.set("AcroForm", Object::Dict(form));
        update.put(catalog_id, Object::Dict(catalog));
    }
    Ok(())
}
