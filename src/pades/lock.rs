//! The fields that a signature locks (ISO 32000-1, table 233 and section 12.8.2.4).

#[cfg(test)]
mod tests;

use std::borrow::Cow;
use std::collections::HashSet;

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
        let dict = lock_dict(reader, field)?;
        dict.map(|dict| Self::read(reader, &dict)).transpose()
    }

    /// Whether it reaches the field with this full name: a field it names stands for its children too.
    fn reaches(&self, field: &str) -> bool {
        let lists = |names: &[Vec<u8>]| {
            names.iter().any(|name| {
                let rest = field.strip_prefix(decode_text(name).as_str());
                rest.is_some_and(|rest| rest.is_empty() || rest.starts_with('.'))
            })
        };
        match self {
            Self::All => true,
            Self::Include(names) => lists(names),
            Self::Exclude(names) => !lists(names),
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
    /// The `/P` of its `/Lock`: 1 allows no changes, and 2 no annotations.
    permission: Option<i64>,
}

impl Locks {
    pub(super) fn is_empty(&self) -> bool {
        self.fields.is_empty() && self.permission.is_none()
    }

    /// About how many bytes are read to tell whether they reach a field.
    pub(super) fn size(&self) -> usize {
        let names = self.fields.iter().map(|lock| match lock {
            Lock::All => 0,
            Lock::Include(names) | Lock::Exclude(names) => names
                .iter()
                .map(|name| size_of::<Vec<u8>>() + name.len())
                .sum(),
        });
        size_of::<Self>() + names.sum::<usize>()
    }

    /// Whether one of them reaches the field with this full name.
    pub(super) fn reaches(&self, field: &str) -> bool {
        self.fields.iter().any(|lock| lock.reaches(field))
    }

    /// The `/P` of the `/Lock`, if it has one; one that the standard does not define allows as
    /// little as 1.
    pub(super) fn permission(&self) -> Option<i64> {
        let defined = |p| if (1..=3).contains(&p) { p } else { 1 };
        self.permission.map(defined)
    }
}

/// The locks of a signed `field`: its `/Lock`, also if its `signature` does not apply it, and each
/// `FieldMDP` of the signature.
pub(super) fn of_signed(
    reader: &Reader<'_>,
    field: &Dict,
    signature: &Dict,
) -> Result<Locks, PdfError> {
    let mut locks = Locks::default();
    if let Some(lock) = lock_dict(reader, field)? {
        locks.fields.push(Lock::read(reader, &lock)?);
        locks.permission = match reader.lookup(&lock, "P")?.as_deref() {
            None => None,
            Some(Object::Int(p)) => Some(*p),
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

fn lock_dict(reader: &Reader<'_>, field: &Dict) -> Result<Option<Dict>, PdfError> {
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
            if field.locks()?.permission == Some(1) {
                return Err(PdfError::LockedAgainstChanges(field.name().to_owned()));
            }
        }
        Ok(())
    }

    /// Whether the `/Lock` of a signed field forbids new annotations.
    pub(super) fn lock_forbids_annotations(&self) -> Result<bool, PdfError> {
        for field in &self.fields {
            if matches!(field.locks()?.permission, Some(1 | 2)) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// An error if a signature of the PDF locks the field with this full name, or may do so.
    pub(super) fn check_locks(&self, name: &str) -> Result<(), PdfError> {
        for field in &self.fields {
            if field.locks()?.reaches(name) {
                return Err(PdfError::FieldLocked(name.to_owned()));
            }
        }
        Ok(())
    }

    /// The first `SignatureN` that is not in use and that no lock reaches, or else the first that is
    /// not in use.
    pub(super) fn free_name(&self) -> Option<String> {
        let mut locked = HashSet::new();
        let mut exempt: Vec<HashSet<String>> = Vec::new();
        let locks = self.fields.iter().filter_map(|field| field.locks().ok());
        for lock in locks.flat_map(|locks| &locks.fields) {
            match lock {
                Lock::All => exempt.push(HashSet::new()),
                Lock::Include(names) => locked.extend(names.iter().map(|name| decode_text(name))),
                Lock::Exclude(names) => {
                    exempt.push(names.iter().map(|name| decode_text(name)).collect());
                }
            }
        }
        // Without periods, only its own name reaches a field.
        let is_free = |name: &String| {
            !locked.contains(name) && exempt.iter().all(|names| names.contains(name))
        };
        let unused = || {
            let names = (1_u64..).map(|n| format!("Signature{n}"));
            names.filter(|name| !self.names.contains(name))
        };
        let free = if exempt.is_empty() {
            let listed = locked.len();
            unused().take(listed + 1).find(is_free)
        } else {
            // The only valid names are the listed ones: compare them as numbers, never parse them.
            // A valid name is in every list, so the first one holds the candidates.
            let mut listed: Vec<&str> = exempt[0]
                .iter()
                .map(String::as_str)
                .filter(|name| signature_number(name).is_some())
                .collect();
            listed.sort_by_key(|name| (name.len(), *name));
            listed
                .into_iter()
                .map(str::to_owned)
                .find(|name| !self.names.contains(name) && is_free(name))
        };
        free.or_else(|| unused().next())
    }
}

/// The digits of a `SignatureN` that rades would generate: from 1, decimal, no leading zero.
fn signature_number(name: &str) -> Option<&str> {
    let digits = name.strip_prefix("Signature")?;
    let canonical = !digits.is_empty()
        && digits.bytes().all(|b| b.is_ascii_digit())
        && !digits.starts_with('0');
    canonical.then_some(digits)
}

fn names(reader: &Reader<'_>, dict: &Dict) -> Result<Vec<Vec<u8>>, PdfError> {
    let fields = reader.lookup(dict, "Fields")?;
    let Object::Array(items) = &*fields.ok_or(PdfError::MissingEntry("/Fields"))? else {
        return Err(PdfError::InvalidEntry("/Fields"));
    };
    reader.budget.spend(size_of_val(items.as_slice()))?;
    let mut names = Vec::with_capacity(items.len());
    for item in items {
        match reader.follow(item)?.into_owned() {
            Object::Str(name) => names.push(name),
            _ => return Err(PdfError::InvalidEntry("/Fields")),
        }
    }
    Ok(names)
}
