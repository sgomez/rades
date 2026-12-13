//! The certification (DocMDP) of a PDF.

use crate::pdf::{Dict, Object, PdfError, Reader};

/// What changes a certified PDF allows after it (the `/P` of DocMDP).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CertificationLevel {
    /// `/P 1`: none.
    NoChanges,
    /// `/P 2`, also when `/P` is missing: filling in forms and signing.
    FormFilling,
    /// `/P 3`: also annotations.
    Annotations,
    /// A `/P` that the standard does not define.
    Unknown(i64),
}

/// The level a signature dictionary certifies at, if its `/Reference` has a DocMDP.
pub(super) fn of_signature(
    reader: &Reader<'_>,
    signature: &Dict,
) -> Result<Option<CertificationLevel>, PdfError> {
    let Some(references) = reader.lookup(signature, "Reference")? else {
        return Ok(None);
    };
    let Object::Array(references) = &*references else {
        return Err(PdfError::InvalidEntry("/Reference"));
    };
    for reference in references {
        let Object::Dict(reference) = &*reader.follow(reference)? else {
            continue;
        };
        let method = reader.lookup(reference, "TransformMethod")?;
        if !matches!(method.as_deref(), Some(Object::Name(name)) if name == b"DocMDP") {
            continue;
        }
        let params = reader.lookup(reference, "TransformParams")?;
        let level = match params.as_deref() {
            Some(Object::Dict(params)) => level(reader, params)?,
            _ => CertificationLevel::FormFilling,
        };
        return Ok(Some(level));
    }
    Ok(None)
}

fn level(reader: &Reader<'_>, params: &Dict) -> Result<CertificationLevel, PdfError> {
    Ok(match reader.lookup(params, "P")?.as_deref() {
        None => CertificationLevel::FormFilling,
        Some(Object::Int(1)) => CertificationLevel::NoChanges,
        Some(Object::Int(2)) => CertificationLevel::FormFilling,
        Some(Object::Int(3)) => CertificationLevel::Annotations,
        Some(Object::Int(other)) => CertificationLevel::Unknown(*other),
        Some(_) => return Err(PdfError::InvalidEntry("/P")),
    })
}

/// The level of the signature in `/Perms /DocMDP` of the catalog, if there is one.
pub(super) fn of_catalog(
    reader: &Reader<'_>,
    catalog: &Dict,
) -> Result<Option<CertificationLevel>, PdfError> {
    let Some(perms) = reader.lookup(catalog, "Perms")? else {
        return Ok(None);
    };
    let Object::Dict(perms) = &*perms else {
        return Err(PdfError::InvalidEntry("/Perms"));
    };
    let Some(signature) = reader.lookup(perms, "DocMDP")? else {
        return Ok(None);
    };
    let Object::Dict(signature) = &*signature else {
        return Err(PdfError::InvalidEntry("/DocMDP"));
    };
    Ok(Some(
        of_signature(reader, signature)?.unwrap_or(CertificationLevel::FormFilling),
    ))
}
