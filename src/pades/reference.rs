//! The `/Reference` of a signature dictionary (ISO 32000-1, section 12.8.1, table 253).

use std::borrow::Cow;

use crate::pdf::{Dict, Object, PdfError, Reader};

/// The `/V` of a signature dictionary whose `/Reference` a validator must not ignore.
const REFERENCE_IS_CRITICAL: i64 = 1;

/// The `/TransformParams` of each reference of `signature` with this `/TransformMethod`.
pub(super) fn params(
    reader: &Reader<'_>,
    signature: &Dict,
    method: &str,
) -> Result<Vec<Option<Object>>, PdfError> {
    let Some(references) = reader.lookup(signature, "Reference")? else {
        return Ok(Vec::new());
    };
    let Object::Array(references) = &*references else {
        return Err(PdfError::InvalidEntry("/Reference"));
    };
    let mut found = Vec::new();
    for reference in references {
        let Object::Dict(reference) = &*reader.follow(reference)? else {
            continue;
        };
        let written = reader.lookup(reference, "TransformMethod")?;
        if !matches!(written.as_deref(), Some(Object::Name(name)) if name == method.as_bytes()) {
            continue;
        }
        let params = reader.lookup(reference, "TransformParams")?;
        found.push(params.map(Cow::into_owned));
    }
    Ok(found)
}

/// A reference with this `/TransformMethod`, whose parameters are `entries`.
pub(super) fn new(method: &str, entries: Vec<(&str, Object)>) -> Dict {
    let mut params = Dict::default().with("Type", Object::name("TransformParams"));
    for (key, value) in entries {
        params.set(key, value);
    }
    Dict::default()
        .with("Type", Object::name("SigRef"))
        .with("TransformMethod", Object::name(method))
        .with(
            "TransformParams",
            Object::Dict(params.with("V", Object::name("1.2"))),
        )
}

/// Gives the signature `dict` these references, if there is any.
pub(super) fn add(dict: &mut Dict, references: Vec<Dict>) {
    if references.is_empty() {
        return;
    }
    let references = references.into_iter().map(Object::Dict).collect();
    dict.set("Reference", Object::Array(references));
    dict.set("V", Object::Int(REFERENCE_IS_CRITICAL));
}
