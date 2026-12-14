//! The certification (`DocMDP`) of a PDF.

use super::{Document, reference};
use crate::pdf::{Dict, Id, Object, PdfError, Reader, Update};

/// What changes a certified PDF allows after it (the `/P` of `DocMDP`).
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

/// The level a signature dictionary certifies at, if its `/Reference` has a `DocMDP`.
pub(super) fn of_signature(
    reader: &Reader<'_>,
    signature: &Dict,
) -> Result<Option<CertificationLevel>, PdfError> {
    let found = reference::params(reader, signature, "DocMDP")?;
    let Some(params) = found.first() else {
        return Ok(None);
    };
    match params {
        Some(Object::Dict(params)) => level(reader, params).map(Some),
        _ => Ok(Some(CertificationLevel::FormFilling)),
    }
}

fn level(reader: &Reader<'_>, params: &Dict) -> Result<CertificationLevel, PdfError> {
    Ok(match reader.lookup(params, "P")?.as_deref() {
        Some(Object::Int(1)) => CertificationLevel::NoChanges,
        None | Some(Object::Int(2)) => CertificationLevel::FormFilling,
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

impl Document<'_> {
    /// An error if the certification of the PDF forbids another signature, or if this one is to
    /// certify at `level` and cannot.
    pub(super) fn check_certification(
        &self,
        level: Option<CertificationLevel>,
    ) -> Result<(), PdfError> {
        if level.is_some() && (self.certification().is_some() || self.has_signatures()) {
            return Err(PdfError::CertificationNotFirst);
        }
        for certification in &self.certifications {
            if permission(*certification)? == 1 {
                return Err(PdfError::CertifiedAgainstChanges);
            }
        }
        level.map_or(Ok(()), |level| permission(level).map(|_| ()))
    }

    pub(super) fn certification_forbids_annotations(&self) -> bool {
        let forbids = |level: &CertificationLevel| *level != CertificationLevel::Annotations;
        self.certifications.iter().any(forbids)
    }

    pub(super) fn has_signatures(&self) -> bool {
        self.fields.iter().any(|field| field.signature().is_some())
    }
}

/// The `/P` of a level that the standard defines.
pub(super) fn permission(level: CertificationLevel) -> Result<i64, PdfError> {
    match level {
        CertificationLevel::NoChanges => Ok(1),
        CertificationLevel::FormFilling => Ok(2),
        CertificationLevel::Annotations => Ok(3),
        CertificationLevel::Unknown(p) => Err(PdfError::UnknownCertificationLevel(p)),
    }
}

/// Makes the signature that is the object `id` the certification of the PDF at `level`, and gives
/// the reference for its dictionary.
pub(super) fn add(
    update: &mut Update<'_>,
    id: Id,
    level: CertificationLevel,
) -> Result<Dict, PdfError> {
    let reference = reference::new("DocMDP", vec![("P", Object::Int(permission(level)?))]);
    let mut perms = update.catalog_dict("/Perms")?;
    perms.set("DocMDP", Object::Ref(id));
    update.set_catalog_dict("/Perms", perms)?;
    Ok(reference)
}
