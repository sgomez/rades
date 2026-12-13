//! Who signs and where, shared by every format (EN 319 122-1, sections 5.11.2 and 5.11.3).

use der::asn1::{Any, BmpString, ObjectIdentifier, PrintableString, SetOfVec};
use der::{Choice, Decode, Encode, Sequence};
use x509_cert::attr::Attribute;

use crate::Error;

pub(crate) const ID_SIGNER_LOCATION: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.17");
pub(crate) const ID_SIGNER_ATTRIBUTES_V2: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("0.4.0.19122.1.1");
const ID_AT_ROLE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.72");
const POSTAL_ADDRESS_LINES: std::ops::RangeInclusive<usize> = 1..=6;

#[derive(Choice)]
enum DirectoryString {
    #[asn1(type = "UTF8String")]
    Utf8(String),
    Printable(PrintableString),
    Bmp(BmpString),
}

impl DirectoryString {
    fn text(&self) -> String {
        match self {
            Self::Utf8(text) => text.clone(),
            Self::Printable(text) => text.as_str().to_owned(),
            Self::Bmp(text) => text.to_string(),
        }
    }
}

#[derive(Sequence)]
struct SignerLocationAsn {
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT", optional = "true")]
    country: Option<DirectoryString>,
    #[asn1(context_specific = "1", tag_mode = "EXPLICIT", optional = "true")]
    locality: Option<DirectoryString>,
    #[asn1(context_specific = "2", tag_mode = "EXPLICIT", optional = "true")]
    postal_address: Option<Vec<DirectoryString>>,
}

#[derive(Sequence)]
struct SignerAttributesV2Asn {
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT", optional = "true")]
    claimed_attributes: Option<Vec<Attribute>>,
    #[asn1(context_specific = "1", tag_mode = "EXPLICIT", optional = "true")]
    certified_attributes: Option<Any>,
    #[asn1(context_specific = "2", tag_mode = "EXPLICIT", optional = "true")]
    signed_assertions: Option<Any>,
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
        let utf8 = |text: &String| DirectoryString::Utf8(text.clone());
        Ok(SignerLocationAsn {
            country: self.country.as_ref().map(utf8),
            locality: self.locality.as_ref().map(utf8),
            postal_address: self
                .postal_address
                .as_ref()
                .map(|lines| lines.iter().map(utf8).collect()),
        }
        .to_der()?)
    }
}

impl<'a> Decode<'a> for SignerLocation {
    type Error = der::Error;

    fn decode<R: der::Reader<'a>>(reader: &mut R) -> der::Result<Self> {
        let asn = SignerLocationAsn::decode(reader)?;
        Ok(Self {
            country: asn.country.as_ref().map(DirectoryString::text),
            locality: asn.locality.as_ref().map(DirectoryString::text),
            postal_address: asn
                .postal_address
                .map(|lines| lines.iter().map(DirectoryString::text).collect()),
        })
    }
}

/// The `signer-attributes-v2` attribute: in what capacity the signer signs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SignerAttributesV2 {
    roles: Vec<String>,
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

    /// The claimed roles, in encoding order; other claimed attributes are not listed.
    #[must_use]
    pub fn roles(&self) -> &[String] {
        &self.roles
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
        if self.roles.is_empty() {
            return Err(Error::NoClaimedRoles);
        }
        let claimed = self
            .roles
            .iter()
            .map(|role| {
                Ok(Attribute {
                    oid: ID_AT_ROLE,
                    values: SetOfVec::try_from(vec![Any::from_der(
                        &DirectoryString::Utf8(role.clone()).to_der()?,
                    )?])?,
                })
            })
            .collect::<der::Result<Vec<_>>>()?;
        Ok(SignerAttributesV2Asn {
            claimed_attributes: Some(claimed),
            certified_attributes: None,
            signed_assertions: None,
        }
        .to_der()?)
    }
}

impl<'a> Decode<'a> for SignerAttributesV2 {
    type Error = der::Error;

    fn decode<R: der::Reader<'a>>(reader: &mut R) -> der::Result<Self> {
        let asn = SignerAttributesV2Asn::decode(reader)?;
        let roles = asn
            .claimed_attributes
            .into_iter()
            .flatten()
            .filter(|attribute| attribute.oid == ID_AT_ROLE)
            .flat_map(|attribute| attribute.values.into_vec())
            .filter_map(|value| DirectoryString::from_der(&value.to_der().ok()?).ok())
            .map(|text| text.text())
            .collect();
        Ok(Self {
            roles,
            certified_attributes: asn.certified_attributes.map(|a| a.to_der()).transpose()?,
            signed_assertions: asn.signed_assertions.map(|a| a.to_der()).transpose()?,
        })
    }
}
