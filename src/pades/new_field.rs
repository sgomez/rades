//! Adding a signature field to a PDF (ISO 32000-1, sections 12.5.6.19 and 12.7.4.5).

use super::Document;
use crate::pdf::{Dict, Id, Object, PdfError, Update, encode_text};

/// The Print and Locked flags of an annotation.
const PRINT_AND_LOCKED: i64 = 4 | 128;
/// `SignaturesExist` and `AppendOnly`.
const SIGNED: i64 = 3;

/// The name for a new field: the one `given`, or the first free `SignatureN`.
pub(super) fn name(document: &Document<'_>, given: Option<&str>) -> Result<String, PdfError> {
    let Some(name) = given else {
        let free = document.free_name();
        return free.ok_or(PdfError::Limit("the number of fields"));
    };
    if name.is_empty() || name.contains('.') {
        return Err(PdfError::InvalidFieldName(name.to_owned()));
    }
    if document.names.contains(name) {
        return Err(PdfError::FieldNameInUse(name.to_owned()));
    }
    Ok(name.to_owned())
}

/// Where the widget of a field is and what is seen of it.
pub(super) struct Look {
    pub(super) page: Id,
    pub(super) rect: Object,
    pub(super) appearance: Option<Id>,
}

impl Look {
    pub(super) fn invisible(update: &Update<'_>) -> Result<Self, PdfError> {
        Ok(Self {
            page: update.first_page()?.0,
            rect: Object::Array(vec![Object::Int(0); 4]),
            appearance: None,
        })
    }
}

/// Adds to the form and to a page a field that holds `signature`.
pub(super) fn add(
    update: &mut Update<'_>,
    name: &str,
    signature: Id,
    look: Look,
) -> Result<(), PdfError> {
    let (_, Object::Dict(mut page)) = update.locate(&Object::Ref(look.page))? else {
        return Err(PdfError::InvalidEntry("/Kids"));
    };
    let field_id = update.new_id()?;
    let mut field = Dict::default()
        .with("Type", Object::name("Annot"))
        .with("Subtype", Object::name("Widget"))
        .with("FT", Object::name("Sig"))
        .with("T", Object::Str(encode_text(name)))
        .with("F", Object::Int(PRINT_AND_LOCKED))
        .with("Rect", look.rect)
        .with("P", Object::Ref(look.page))
        .with("V", Object::Ref(signature));
    if let Some(appearance) = look.appearance {
        let normal = Dict::default().with("N", Object::Ref(appearance));
        field.set("AP", Object::Dict(normal));
    }
    update.put(field_id, Object::Dict(field));

    update.append(&mut page, "/Annots", Object::Ref(field_id))?;
    update.put(look.page, Object::Dict(page));
    mark_signed(update, Some(field_id))
}

/// Sets `/SigFlags` in the form, which gets `field` in its `/Fields` if there is one.
pub(super) fn mark_signed(update: &mut Update<'_>, field: Option<Id>) -> Result<(), PdfError> {
    let mut form = update.catalog_dict("/AcroForm")?;
    if let Some(field) = field {
        update.append(&mut form, "/Fields", Object::Ref(field))?;
    }
    form.set("SigFlags", Object::Int(SIGNED));
    update.set_catalog_dict("/AcroForm", form)
}
