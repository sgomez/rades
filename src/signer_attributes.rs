//! Who signs and where, shared by every format (EN 319 122-1, sections 5.2.5 and 5.2.6).

use der::asn1::{Any, BmpString, ObjectIdentifier, PrintableString, SetOfVec};
use der::{Encode, Sequence, Tag};
use x509_cert::attr::Attribute;

use crate::Error;
use crate::ber::{self, Element, Elements};
use crate::cms::read::{CONTEXT_0, CONTEXT_1, CONTEXT_2, SEQUENCE, SET, explicit};

pub(crate) const ID_SIGNER_LOCATION: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.17");
pub(crate) const ID_SIGNER_ATTRIBUTES_V2: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("0.4.0.19122.1.1");
const ID_AT_ROLE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.72");
const POSTAL_ADDRESS_LINES: std::ops::RangeInclusive<usize> = 1..=6;

const UTF8_STRING: u8 = 0x0c;
const PRINTABLE_STRING: u8 = 0x13;
const TELETEX_STRING: u8 = 0x14;
/// A tag the `der` crate does not know, so whatever may hold one is read as [`Element`]s.
const UNIVERSAL_STRING: u8 = 0x1c;

/// The text of a `DirectoryString` (X.520). A `TeletexString` is taken as Latin-1, which is how
/// most programs write it.
fn directory_string(element: Element<'_>) -> ber::Result<String> {
    Ok(match element.tag() {
        UTF8_STRING => element.decode()?,
        PRINTABLE_STRING => element.decode::<PrintableString>()?.as_str().to_owned(),
        TELETEX_STRING => element.contents().iter().copied().map(char::from).collect(),
        UNIVERSAL_STRING => universal_string(element.contents())
            .ok_or_else(|| der::Error::from(der::ErrorKind::Failed))?,
        _ => element.decode::<BmpString>()?.to_string(),
    })
}

/// Text in UTF-32, big-endian.
fn universal_string(bytes: &[u8]) -> Option<String> {
    bytes
        .chunks(4)
        .map(|c| char::from_u32(u32::from_be_bytes(c.try_into().ok()?)))
        .collect()
}

fn optional<'a>(fields: &mut Elements<'a>, tag: u8) -> ber::Result<Option<Element<'a>>> {
    let field = fields.read_if(tag)?;
    field.map(|field| explicit(field, tag)).transpose()
}

fn check_text(text: &str, field: &'static str) -> Result<(), Error> {
    if text.is_empty() {
        return Err(Error::EmptyText { field });
    }
    Ok(())
}

/// Each text a `DirectoryString`, written as its `UTF8String` choice.
#[derive(Sequence)]
struct SignerLocationAsn {
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT", optional = "true")]
    country: Option<String>,
    #[asn1(context_specific = "1", tag_mode = "EXPLICIT", optional = "true")]
    locality: Option<String>,
    #[asn1(context_specific = "2", tag_mode = "EXPLICIT", optional = "true")]
    postal_address: Option<Vec<String>>,
}

/// `SignerAttributesV2` with claimed attributes only.
#[derive(Sequence)]
struct SignerAttributesV2Asn {
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT")]
    claimed_attributes: Vec<Attribute>,
}

/// The `signer-location` attribute: where the signer signs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SignerLocation {
    country: Option<String>,
    locality: Option<String>,
    postal_address: Option<Vec<String>>,
}

impl SignerLocation {
    /// A location with no field yet; signing needs at least one.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the country name.
    #[must_use]
    pub fn country(mut self, country: impl Into<String>) -> Self {
        self.country = Some(country.into());
        self
    }

    /// Sets the locality name.
    #[must_use]
    pub fn locality(mut self, locality: impl Into<String>) -> Self {
        self.locality = Some(locality.into());
        self
    }

    /// Sets the postal address, one to six lines.
    #[must_use]
    pub fn postal_address<L: Into<String>>(mut self, lines: impl IntoIterator<Item = L>) -> Self {
        self.postal_address = Some(lines.into_iter().map(Into::into).collect());
        self
    }

    /// The country name.
    #[must_use]
    pub fn country_name(&self) -> Option<&str> {
        self.country.as_deref()
    }

    /// The locality name.
    #[must_use]
    pub fn locality_name(&self) -> Option<&str> {
        self.locality.as_deref()
    }

    /// The postal address lines.
    #[must_use]
    pub fn postal_address_lines(&self) -> Option<&[String]> {
        self.postal_address.as_deref()
    }

    pub(crate) fn to_der(&self) -> Result<Vec<u8>, Error> {
        if self.country.is_none() && self.locality.is_none() && self.postal_address.is_none() {
            return Err(Error::EmptySignerLocation);
        }
        if let Some(lines) = &self.postal_address {
            if !POSTAL_ADDRESS_LINES.contains(&lines.len()) {
                return Err(Error::PostalAddressLines {
                    actual: lines.len(),
                });
            }
        }
        for (text, field) in [(&self.country, "country"), (&self.locality, "locality")] {
            text.iter().try_for_each(|text| check_text(text, field))?;
        }
        for line in self.postal_address.iter().flatten() {
            check_text(line, "postal address line")?;
        }
        Ok(SignerLocationAsn {
            country: self.country.clone(),
            locality: self.locality.clone(),
            postal_address: self.postal_address.clone(),
        }
        .to_der()?)
    }
    pub(crate) fn from_der(der: &[u8]) -> ber::Result<Self> {
        let mut fields = Element::from_ber(der)?.children(SEQUENCE)?;
        let location = Self {
            country: optional(&mut fields, CONTEXT_0)?
                .map(directory_string)
                .transpose()?,
            locality: optional(&mut fields, CONTEXT_1)?
                .map(directory_string)
                .transpose()?,
            postal_address: optional(&mut fields, CONTEXT_2)?
                .map(|lines| {
                    lines
                        .children(SEQUENCE)?
                        .map(|line| directory_string(line?))
                        .collect::<ber::Result<_>>()
                })
                .transpose()?,
        };
        fields.finish()?;
        Ok(location)
    }
}

/// The `signer-attributes-v2` attribute: in what capacity the signer signs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SignerAttributesV2 {
    roles: Vec<String>,
    unreadable_roles: Vec<Vec<u8>>,
    other_claimed_attributes: bool,
    certified_attributes: Option<Vec<u8>>,
    signed_assertions: Option<Vec<u8>>,
}

impl SignerAttributesV2 {
    /// Claimed roles, each an X.509 `role` attribute; signing needs at least one.
    #[must_use]
    pub fn claimed_roles<R: Into<String>>(roles: impl IntoIterator<Item = R>) -> Self {
        Self {
            roles: roles.into_iter().map(Into::into).collect(),
            ..Self::default()
        }
    }

    /// Adds certified attributes, as the DER `CertifiedAttributesV2` a decoded signature holds.
    #[must_use]
    pub fn with_certified_attributes(mut self, der: impl Into<Vec<u8>>) -> Self {
        self.certified_attributes = Some(der.into());
        self
    }

    pub(crate) fn has_unwritable_parts(&self) -> bool {
        self.signed_assertions.is_some()
            || !self.unreadable_roles.is_empty()
            || self.other_claimed_attributes
    }

    /// The claimed roles, in encoding order; other claimed attributes are not listed, and signing
    /// with them is an error.
    #[must_use]
    pub fn roles(&self) -> &[String] {
        &self.roles
    }

    /// The values of the `role` attribute that are not a readable `DirectoryString`, each as DER,
    /// in encoding order; a `RoleSyntax` is one of them.
    #[must_use]
    pub fn unreadable_roles(&self) -> &[Vec<u8>] {
        &self.unreadable_roles
    }

    /// The DER `CertifiedAttributesV2`, as found in a decoded signature.
    #[must_use]
    pub fn certified_attributes(&self) -> Option<&[u8]> {
        self.certified_attributes.as_deref()
    }

    /// The DER `SignedAssertions`, as found in a decoded signature.
    #[must_use]
    pub fn signed_assertions(&self) -> Option<&[u8]> {
        self.signed_assertions.as_deref()
    }

    pub(crate) fn to_der(&self) -> Result<Vec<u8>, Error> {
        if self.certified_attributes.is_some()
            || self.signed_assertions.is_some()
            || !self.unreadable_roles.is_empty()
            || self.other_claimed_attributes
        {
            return Err(Error::UnsupportedSignerAttributes);
        }
        if self.roles.is_empty() {
            return Err(Error::NoClaimedRoles);
        }
        let claimed = self
            .roles
            .iter()
            .map(|role| {
                check_text(role, "role")?;
                Ok(Attribute {
                    oid: ID_AT_ROLE,
                    values: SetOfVec::try_from(vec![Any::new(Tag::Utf8String, role.as_bytes())?])?,
                })
            })
            .collect::<Result<Vec<_>, Error>>()?;
        Ok(SignerAttributesV2Asn {
            claimed_attributes: claimed,
        }
        .to_der()?)
    }
    pub(crate) fn from_der(der: &[u8]) -> ber::Result<Self> {
        let mut fields = Element::from_ber(der)?.children(SEQUENCE)?;
        let mut roles = Vec::new();
        let mut unreadable_roles = Vec::new();
        let mut other_claimed_attributes = false;
        if let Some(claimed) = optional(&mut fields, CONTEXT_0)? {
            for attribute in claimed.children(SEQUENCE)? {
                let mut attribute = attribute?.children(SEQUENCE)?;
                let oid: ObjectIdentifier = attribute.read()?.decode()?;
                let values = attribute.read()?.children(SET)?;
                attribute.finish()?;
                other_claimed_attributes |= oid != ID_AT_ROLE;
                for value in values {
                    let value = value?;
                    if oid == ID_AT_ROLE {
                        match directory_string(value) {
                            Ok(role) => roles.push(role),
                            Err(_) => unreadable_roles.push(value.to_der()?),
                        }
                    }
                }
            }
        }
        let mut raw = |tag| optional(&mut fields, tag)?.map(Element::to_der).transpose();
        let attributes = Self {
            roles,
            unreadable_roles,
            other_claimed_attributes,
            certified_attributes: raw(CONTEXT_1)?,
            signed_assertions: raw(CONTEXT_2)?,
        };
        fields.finish()?;
        Ok(attributes)
    }
}
