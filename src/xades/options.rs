//! What the caller chooses beyond the certificate, the algorithm and the signing time.

use std::fmt::Write as _;

use super::Canonicalization;
use super::signature::escape;
use crate::{Error, SignerAttributesV2, SignerLocation, xml};

const POSTAL_LINES: [&str; 3] = ["StreetAddress", "StateOrProvince", "PostalCode"];

/// `XAdES` options; none of them writes a property EN 319 132-1 forbids at baseline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    signature_canonicalization: Canonicalization,
    production_place: Option<SignerLocation>,
    signer_attributes: Option<SignerAttributesV2>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            signature_canonicalization: Canonicalization::Exclusive,
            production_place: None,
            signer_attributes: None,
        }
    }
}

impl Options {
    /// Canonicalization of what rades writes, `ds:SignedInfo` and `xades:SignedProperties`:
    /// one of the three without comments, exclusive by default.
    #[must_use]
    pub fn signature_canonicalization(mut self, canonicalization: Canonicalization) -> Self {
        self.signature_canonicalization = canonicalization;
        self
    }

    /// Where the signer signs, written as `SignatureProductionPlaceV2`: the locality as `City`,
    /// the country as `CountryName` and up to three postal address lines as `StreetAddress`,
    /// `StateOrProvince` and `PostalCode`, in that order.
    #[must_use]
    pub fn production_place(mut self, location: SignerLocation) -> Self {
        self.production_place = Some(location);
        self
    }

    /// The signer's claimed roles, written as `SignerRoleV2`.
    ///
    /// Certified attributes and signed assertions cannot be written; signing with them is an
    /// error.
    #[must_use]
    pub fn signer_attributes(mut self, attributes: SignerAttributesV2) -> Self {
        self.signer_attributes = Some(attributes);
        self
    }

    /// The `SignatureProductionPlaceV2` and `SignerRoleV2` elements, as the options ask.
    pub(super) fn signer_properties(&self) -> Result<String, Error> {
        let mut out = String::new();
        if let Some(location) = &self.production_place {
            // The DER form of the shared type holds the checks every format applies.
            location.to_der()?;
            out.push_str("<xades:SignatureProductionPlaceV2>");
            let lines = location.postal_address_lines().unwrap_or_default();
            if lines.len() > POSTAL_LINES.len() {
                return Err(Error::XadesPostalAddressLines {
                    actual: lines.len(),
                });
            }
            let mut field = |name: &str, text: Option<&str>| {
                if let Some(text) = text {
                    let _ = write!(out, "<xades:{name}>{}</xades:{name}>", escape(text, false));
                }
            };
            field("City", location.locality_name());
            for (name, line) in POSTAL_LINES.iter().zip(lines) {
                field(name, Some(line));
            }
            field("CountryName", location.country_name());
            out.push_str("</xades:SignatureProductionPlaceV2>");
        }
        if let Some(attributes) = &self.signer_attributes {
            attributes.to_der()?;
            out.push_str("<xades:SignerRoleV2><xades:ClaimedRoles>");
            for role in attributes.roles() {
                let _ = write!(
                    out,
                    "<xades:ClaimedRole>{}</xades:ClaimedRole>",
                    escape(role, false)
                );
            }
            out.push_str("</xades:ClaimedRoles></xades:SignerRoleV2>");
        }
        Ok(out)
    }

    /// The canonicalization of what rades writes; the ones with comments are never created.
    pub(super) fn written_canonicalization(&self) -> Result<xml::Canonicalization, Error> {
        let method = match self.signature_canonicalization {
            Canonicalization::Inclusive10 => xml::Method::Inclusive10,
            Canonicalization::Inclusive11 => xml::Method::Inclusive11,
            Canonicalization::Exclusive => xml::Method::Exclusive,
            _ => return Err(Error::CanonicalizationWithComments),
        };
        Ok(xml::Canonicalization::new(method, false))
    }
}
