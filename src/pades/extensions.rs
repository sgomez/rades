//! Adobe's extension level 8 in the catalog (ISO 32000-1 section 7.12), which a PDF 1.7 file needs.

use crate::pdf::{Dict, Object, PdfError, PdfVersion, Update};

const SIGNED_VERSION: PdfVersion = PdfVersion { major: 1, minor: 7 };
const LEVEL: i64 = 8;

/// Declares `/ADBE` level 8 in a 1.7 file with neither it nor `/ESIC`; any other file is left as is.
pub(super) fn declare(update: &mut Update<'_>, version: PdfVersion) -> Result<(), PdfError> {
    if version != SIGNED_VERSION {
        return Ok(());
    }
    let mut extensions = update.catalog_dict("/Extensions")?;
    if extensions.get("ADBE")?.is_some() || extensions.get("ESIC")?.is_some() {
        return Ok(());
    }
    let adbe = Dict::default()
        .with("BaseVersion", Object::name("1.7"))
        .with("ExtensionLevel", Object::Int(LEVEL));
    extensions.set("ADBE", Object::Dict(adbe));
    update.set_catalog_dict("/Extensions", extensions)
}
