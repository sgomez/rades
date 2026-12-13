//! Adobe's extension level 8 in the catalog (ISO 32000-1 section 7.12), which a PDF 1.7 file needs.

use crate::pdf::{Dict, Object, PdfError, PdfVersion, Update};

const SIGNED_VERSION: PdfVersion = PdfVersion { major: 1, minor: 7 };
const LEVEL: i64 = 8;

/// Declares `/ADBE` level 8 in a 1.7 file with neither it nor `/ESIC`; any other file is left as is.
pub(super) fn declare(update: &mut Update<'_>, version: PdfVersion) -> Result<(), PdfError> {
    if version != SIGNED_VERSION {
        return Ok(());
    }
    let (catalog_id, _) = update.catalog()?;
    let (_, catalog) = update.locate(&Object::Ref(catalog_id))?;
    let Object::Dict(mut catalog) = catalog else {
        return Err(PdfError::InvalidEntry("/Root"));
    };
    let (extensions_id, extensions) = match catalog.get("Extensions")? {
        Some(extensions) => update.locate(extensions)?,
        None => (None, Object::Null),
    };
    let mut extensions = match extensions {
        Object::Null => Dict::default(),
        Object::Dict(extensions) => extensions,
        _ => return Err(PdfError::InvalidEntry("/Extensions")),
    };
    if extensions.get("ADBE")?.is_some() || extensions.get("ESIC")?.is_some() {
        return Ok(());
    }
    let adbe = Dict::default()
        .with("BaseVersion", Object::name("1.7"))
        .with("ExtensionLevel", Object::Int(LEVEL));
    extensions.set("ADBE", Object::Dict(adbe));
    if let Some(id) = extensions_id {
        update.put(id, Object::Dict(extensions));
    } else {
        catalog.set("Extensions", Object::Dict(extensions));
        update.put(catalog_id, Object::Dict(catalog));
    }
    Ok(())
}
