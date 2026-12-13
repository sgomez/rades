//! The fields that a signature locks (ISO 32000-1, table 233 and section 12.8.2.4).

use std::borrow::Cow;

use super::{Document, reference};
use crate::pdf::{Dict, Id, Object, PdfError, Reader, decode_text};

/// The fields that a `/Lock` or the parameters of a `FieldMDP` name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Lock {
    All,
    Include(Vec<Vec<u8>>),
    Exclude(Vec<Vec<u8>>),
}

impl Lock {
    fn read(reader: &Reader<'_>, dict: &Dict) -> Result<Self, PdfError> {
        let action = reader.lookup(dict, "Action")?;
        match action.as_deref() {
            None => Err(PdfError::MissingEntry("/Action")),
            Some(Object::Name(name)) => match name.as_slice() {
                b"All" => Ok(Self::All),
                b"Include" => Ok(Self::Include(names(reader, dict)?)),
                b"Exclude" => Ok(Self::Exclude(names(reader, dict)?)),
                _ => Err(PdfError::InvalidEntry("/Action")),
            },
            Some(_) => Err(PdfError::InvalidEntry("/Action")),
        }
    }

    /// The `/Lock` of `field`, if it has one.
    pub(super) fn of_field(reader: &Reader<'_>, field: &Dict) -> Result<Option<Self>, PdfError> {
        let lock = dict_of_field(reader, field)?;
        lock.map(|lock| Self::read(reader, &lock)).transpose()
    }

    /// Whether it reaches the field with this full name: a field it names stands for its children too.
    fn reaches(&self, field: &str) -> bool {
        let named = |names: &[Vec<u8>]| {
            names.iter().any(|name| {
                let rest = field.strip_prefix(decode_text(name).as_str());
                rest.is_some_and(|rest| rest.is_empty() || rest.starts_with('.'))
            })
        };
        match self {
            Self::All => true,
            Self::Include(names) => named(names),
            Self::Exclude(names) => !named(names),
        }
    }

    /// The `FieldMDP` reference of a signature that applies this lock.
    pub(super) fn into_reference(self, catalog: Id) -> Dict {
        let (action, names) = match self {
            Self::All => ("All", None),
            Self::Include(names) => ("Include", Some(names)),
            Self::Exclude(names) => ("Exclude", Some(names)),
        };
        let mut entries = vec![("Action", Object::name(action))];
        if let Some(names) = names {
            let names = names.into_iter().map(Object::Str).collect();
            entries.push(("Fields", Object::Array(names)));
        }
        reference::new("FieldMDP", entries).with("Data", Object::Ref(catalog))
    }
}

/// What a signed field locks.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(super) struct Locks {
    fields: Vec<Lock>,
    /// Whether its `/Lock` has a `/P` of 1.
    no_changes: bool,
}

/// The locks of a signed `field`: its `/Lock`, also if its `signature` does not apply it, and each
/// `FieldMDP` of the signature.
pub(super) fn of_signed(
    reader: &Reader<'_>,
    field: &Dict,
    signature: &Dict,
) -> Result<Locks, PdfError> {
    let mut locks = Locks::default();
    if let Some(lock) = dict_of_field(reader, field)? {
        locks.fields.push(Lock::read(reader, &lock)?);
        locks.no_changes = match reader.lookup(&lock, "P")?.as_deref() {
            None => false,
            Some(Object::Int(p)) => *p == 1,
            Some(_) => return Err(PdfError::InvalidEntry("/P")),
        };
    }
    for params in reference::params(reader, signature, "FieldMDP")? {
        match params {
            None => return Err(PdfError::MissingEntry("/TransformParams")),
            Some(Object::Dict(params)) => locks.fields.push(Lock::read(reader, &params)?),
            Some(_) => return Err(PdfError::InvalidEntry("/TransformParams")),
        }
    }
    Ok(locks)
}

fn dict_of_field(reader: &Reader<'_>, field: &Dict) -> Result<Option<Dict>, PdfError> {
    match reader.lookup(field, "Lock")?.map(Cow::into_owned) {
        None => Ok(None),
        Some(Object::Dict(lock)) => Ok(Some(lock)),
        Some(_) => Err(PdfError::InvalidEntry("/Lock")),
    }
}

impl Document<'_> {
    /// An error if the `/Lock` of a signed field forbids another signature, or may do so.
    pub(super) fn check_lock_permissions(&self) -> Result<(), PdfError> {
        for field in &self.fields {
            if field.locks()?.no_changes {
                return Err(PdfError::LockedAgainstChanges(field.name().to_owned()));
            }
        }
        Ok(())
    }

    /// An error if a signature of the PDF locks the field with this full name, or may do so.
    pub(super) fn check_locks(&self, name: &str) -> Result<(), PdfError> {
        for field in &self.fields {
            if field.locks()?.fields.iter().any(|lock| lock.reaches(name)) {
                return Err(PdfError::FieldLocked(name.to_owned()));
            }
        }
        Ok(())
    }
}

fn names(reader: &Reader<'_>, dict: &Dict) -> Result<Vec<Vec<u8>>, PdfError> {
    let fields = reader.lookup(dict, "Fields")?;
    let Object::Array(items) = &*fields.ok_or(PdfError::MissingEntry("/Fields"))? else {
        return Err(PdfError::InvalidEntry("/Fields"));
    };
    let mut names = Vec::with_capacity(items.len());
    for item in items {
        match reader.follow(item)?.into_owned() {
            Object::Str(name) => names.push(name),
            _ => return Err(PdfError::InvalidEntry("/Fields")),
        }
    }
    Ok(names)
}
