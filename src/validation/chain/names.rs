//! Name constraints (RFC 5280, sections 4.2.1.10 and 6.1.3): those of directory names are
//! processed, and any other form that is constrained must not appear below.

use der::asn1::ObjectIdentifier;
use x509_cert::name::Name;

use super::extension::read;
use super::name::NameKey;
use super::{Candidate, OCTETS};
use crate::Certificate;
use crate::ber::{Element, Elements, Error, Result};
use crate::cms::read::SEQUENCE;
use crate::validation::PathRule;

const ID_SUBJECT_ALT_NAME: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.17");
const ID_NAME_CONSTRAINTS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.30");
const EMAIL_ADDRESS: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.1");

const PERMITTED: u8 = 0xa0;
const EXCLUDED: u8 = 0xa1;
const MINIMUM: u8 = 0x80;
const MAXIMUM: u8 = 0x81;

/// A set of forms of `GeneralName`, one bit for the number of each tag.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct Forms(u16);

impl Forms {
    const RFC822_NAME: Self = Self(1 << 1);
    const DIRECTORY_NAME: Self = Self(1 << 4);

    /// That of `name`.
    fn of(name: &Element<'_>) -> Result<Self> {
        match name.tag() {
            tag @ (0x80..=0x88 | 0xa0..=0xa8) => Ok(Self(1 << (tag & 0x0f))),
            actual => Err(Error::UnexpectedTag {
                expected: 0xa4,
                actual,
            }),
        }
    }

    fn add(&mut self, other: Self) {
        self.0 |= other.0;
    }

    fn has_any_of(self, other: Self) -> bool {
        self.0 & other.0 != 0
    }
}

/// The name in a `GeneralName` of the form `directoryName`.
fn directory_name(name: &Element<'_>) -> Result<NameKey> {
    let name = Element::from_ber(name.contents())?.decode::<Name>()?;
    Ok(NameKey::of(&name))
}

/// What a CA says of the names of the certificates below it.
#[derive(Default)]
pub(super) struct NameConstraints {
    permitted: Vec<NameKey>,
    excluded: Vec<NameKey>,
    /// The forms with a subtree that is not processed.
    unprocessed: Forms,
}

impl NameConstraints {
    /// `None` if it has none.
    pub(super) fn of(certificate: &Certificate) -> std::result::Result<Option<Self>, PathRule> {
        read(certificate, ID_NAME_CONSTRAINTS, |value| {
            let mut constraints = Self::default();
            let mut lists = value.children(SEQUENCE)?;
            if let Some(list) = lists.read_if(PERMITTED)? {
                constraints.permitted = constraints.subtrees(list.children(PERMITTED)?)?;
            }
            if let Some(list) = lists.read_if(EXCLUDED)? {
                constraints.excluded = constraints.subtrees(list.children(EXCLUDED)?)?;
            }
            lists.finish()?;
            Ok(constraints)
        })
    }

    /// Those of directory names in `list`, noting the forms of the others.
    fn subtrees(&mut self, list: Elements<'_>) -> Result<Vec<NameKey>> {
        let mut names = Vec::new();
        let mut is_empty = true;
        for subtree in list {
            is_empty = false;
            let mut fields = subtree?.children(SEQUENCE)?;
            let base = fields.read()?;
            let minimum = fields.read_if(MINIMUM)?;
            let maximum = fields.read_if(MAXIMUM)?;
            fields.finish()?;
            let has_distances =
                maximum.is_some() || minimum.is_some_and(|m| m.contents().iter().any(|b| *b != 0));
            let form = Forms::of(&base)?;
            if form == Forms::DIRECTORY_NAME {
                names.push(directory_name(&base)?);
            }
            if form != Forms::DIRECTORY_NAME || has_distances {
                self.unprocessed.add(form);
            }
        }
        if is_empty {
            return Err(Error::MissingElement);
        }
        Ok(names)
    }
}

/// The names of a certificate that constraints may be about.
pub(super) struct Names {
    /// The subject, unless it is empty, and the alternative ones of this form.
    directory: Vec<NameKey>,
    forms: Forms,
}

impl Names {
    pub(super) fn of(certificate: &Certificate) -> std::result::Result<Self, PathRule> {
        let subject = certificate.inner().tbs_certificate().subject();
        let mut names = Self {
            directory: Vec::new(),
            forms: Forms::default(),
        };
        if !subject.is_empty() {
            names.directory.push(NameKey::of(subject));
            names.forms.add(Forms::DIRECTORY_NAME);
        }
        if subject.iter().any(|a| a.oid == EMAIL_ADDRESS) {
            names.forms.add(Forms::RFC822_NAME);
        }
        read(certificate, ID_SUBJECT_ALT_NAME, |value| {
            for name in value.children(SEQUENCE)? {
                let name = name?;
                let form = Forms::of(&name)?;
                names.forms.add(form);
                if form == Forms::DIRECTORY_NAME {
                    names.directory.push(directory_name(&name)?);
                }
            }
            Ok(())
        })?;
        Ok(names)
    }
}

/// The rules that the names of `below`, whether it is the last of the path or not, break among
/// those that `ca` sets.
pub(super) fn broken(ca: &Candidate, below: &Candidate, is_last: bool) -> Vec<PathRule> {
    let Some(constraints) = ca.name_constraints() else {
        return Vec::new();
    };
    if below.is_self_issued && !is_last {
        return Vec::new();
    }
    let names = match below.names() {
        Ok(names) => names,
        Err(rule) => return vec![*rule],
    };
    let is_within =
        |name: &NameKey, subtrees: &[NameKey]| subtrees.iter().any(|s| name.is_within(s));
    let is_permitted =
        |name| constraints.permitted.is_empty() || is_within(name, &constraints.permitted);
    let is_excluded = |name| is_within(name, &constraints.excluded);
    let broken = [
        (
            !names.directory.iter().all(is_permitted),
            PathRule::PermittedNames,
        ),
        (
            names.directory.iter().any(is_excluded),
            PathRule::ExcludedNames,
        ),
        (
            names.forms.has_any_of(constraints.unprocessed),
            PathRule::UnprocessedNameConstraint,
        ),
    ];
    let broken = broken.into_iter();
    broken
        .filter_map(|(is_broken, rule)| is_broken.then_some(rule))
        .collect()
}

/// What [`broken`] takes of the work limit: each name is compared with up to every subtree.
pub(super) fn cost(ca: &Candidate, below: &Candidate) -> usize {
    if ca.name_constraints().is_none() {
        return 0;
    }
    let names = below.names().as_ref().map_or(0, |n| n.directory.len());
    1 + names.saturating_mul(ca.certificate.der().len()) / OCTETS
}
