//! What the caller chooses beyond the certificate, the algorithm and the signing time.

use std::fmt::Write as _;

use super::Canonicalization;
use super::signature::escape;
use crate::{
    CommitmentTypeIndication, DigestAlgorithm, Error, ExplicitPolicy, SignerAttributesV2,
    SignerLocation, xml,
};

const POSTAL_LINES: [&str; 3] = ["StreetAddress", "StateOrProvince", "PostalCode"];

/// `XAdES` options; none of them writes a property EN 319 132-1 forbids at baseline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    signature_canonicalization: Canonicalization,
    production_place: Option<SignerLocation>,
    signer_attributes: Option<SignerAttributesV2>,
    content_canonicalization: Canonicalization,
    commitment_types: Vec<(CommitmentTypeIndication, Vec<usize>)>,
    sign_key_info: bool,
    signature_policy: Option<ExplicitPolicy>,
    insertion_point: Option<String>,
    legacy_digests: Vec<DigestAlgorithm>,
    /// Set only by [`AgeOptions`](super::AgeOptions): v1 properties outside baseline.
    age: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            signature_canonicalization: Canonicalization::Exclusive,
            production_place: None,
            signer_attributes: None,
            content_canonicalization: Canonicalization::Inclusive11,
            commitment_types: Vec::new(),
            sign_key_info: false,
            signature_policy: None,
            insertion_point: None,
            legacy_digests: Vec::new(),
            age: false,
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

    /// Allows these digest algorithms although their TS 119 312 end date has passed; none by
    /// default. SHA-1 is the only one there is.
    #[must_use]
    pub fn legacy_digests(mut self, digests: impl IntoIterator<Item = DigestAlgorithm>) -> Self {
        self.legacy_digests.extend(digests);
        self
    }

    pub(super) fn check_digest(&self, digest: DigestAlgorithm) -> Result<(), Error> {
        digest.check_creation(&self.legacy_digests)
    }

    /// The `SignatureProductionPlaceV2` and `SignerRoleV2` elements, as the options ask.
    pub(super) fn signer_properties(&self) -> Result<String, Error> {
        let version = if self.age { "" } else { "V2" };
        let mut out = String::new();
        if let Some(location) = &self.production_place {
            // The DER form of the shared type holds the checks every format applies.
            location.to_der()?;
            let _ = write!(out, "<xades:SignatureProductionPlace{version}>");
            let lines = location.postal_address_lines().unwrap_or_default();
            if self.age && !lines.is_empty() {
                return Err(Error::AgePostalAddress);
            }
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
            let _ = write!(out, "</xades:SignatureProductionPlace{version}>");
        }
        if let Some(attributes) = &self.signer_attributes {
            attributes.to_der()?;
            let _ = write!(out, "<xades:SignerRole{version}><xades:ClaimedRoles>");
            for role in attributes.roles() {
                let _ = write!(
                    out,
                    "<xades:ClaimedRole>{}</xades:ClaimedRole>",
                    escape(role, false)
                );
            }
            let _ = write!(out, "</xades:ClaimedRoles></xades:SignerRole{version}>");
        }
        Ok(out)
    }

    /// Canonicalization of the caller's XML content: one of the three without comments, C14N 1.1
    /// by default.
    #[must_use]
    pub fn content_canonicalization(mut self, canonicalization: Canonicalization) -> Self {
        self.content_canonicalization = canonicalization;
        self
    }

    /// Puts the signature as the last child of the element whose `xml:id` or `id` attribute has
    /// the value `id`, instead of the root; never inside what it signs.
    ///
    /// Only a signature made through [`Document`](super::Document) in an open XML has a place to
    /// choose; the other packagings refuse it.
    #[must_use]
    pub fn insertion_point(mut self, id: impl Into<String>) -> Self {
        self.insertion_point = Some(id.into());
        self
    }

    pub(super) fn insertion_id(&self) -> Option<&str> {
        self.insertion_point.as_deref()
    }

    /// Whether what rades writes is canonicalized with exclusive C14N.
    pub(crate) fn is_exclusive(&self) -> bool {
        self.signature_canonicalization == Canonicalization::Exclusive
    }

    /// For the packagings that write a new document.
    pub(super) fn no_insertion_point(&self) -> Result<(), Error> {
        match self.insertion_point {
            None => Ok(()),
            Some(_) => Err(Error::InsertionPointNotSupported),
        }
    }

    /// Signs under an explicit signature policy; the implied one cannot be chosen.
    ///
    /// SHA-1 is accepted as the hash of the policy document, which only identifies it. Under the
    /// AGE policy 1.9, `VALIDe` wants v1 properties instead: see
    /// [`Document::sign_age`](super::Document::sign_age).
    #[must_use]
    pub fn signature_policy(mut self, policy: ExplicitPolicy) -> Self {
        self.signature_policy = Some(policy);
        self
    }

    /// The `SignaturePolicyIdentifier` property, empty without a policy.
    pub(super) fn policy_property(&self) -> Result<String, Error> {
        self.signature_policy
            .as_ref()
            .map_or_else(|| Ok(String::new()), super::policy::property)
    }

    /// Adds a commitment type, written by its URI alone; may be called more than once.
    ///
    /// A type with no URI and any qualifier are refused when signing.
    #[must_use]
    pub fn commitment_type(mut self, indication: CommitmentTypeIndication) -> Self {
        self.commitment_types.push((indication, Vec::new()));
        self
    }

    /// As [`commitment_type`](Self::commitment_type), for some of the signed data objects only:
    /// the zero-based positions among the objects given to the signer, written as one
    /// `ObjectReference` each in the order given. No position means all of them.
    ///
    /// An enveloped signature and a `ds:Manifest` have one object. A position that names no
    /// object, or one named twice, is refused when signing.
    #[must_use]
    pub fn commitment_type_for_objects(
        mut self,
        indication: CommitmentTypeIndication,
        positions: impl IntoIterator<Item = usize>,
    ) -> Self {
        self.commitment_types
            .push((indication, positions.into_iter().collect()));
        self
    }

    /// Signs the `ds:KeyInfo`: it gets an `Id`, its own reference and its own `DataObjectFormat`,
    /// and the `SignedProperties` reference stays last. Off by default.
    #[must_use]
    pub fn sign_key_info(mut self, sign: bool) -> Self {
        self.sign_key_info = sign;
        self
    }

    pub(super) fn signs_key_info(&self) -> bool {
        self.sign_key_info
    }

    /// The options of the AGE 1.9 recipe, which only [`AgeOptions`](super::AgeOptions) builds.
    pub(super) fn age() -> Self {
        Self {
            age: true,
            ..Self::default().signature_policy(ExplicitPolicy::age_v1_9())
        }
    }

    pub(super) fn is_age(&self) -> bool {
        self.age
    }

    /// The URIs of the commitment types and the positions of the objects each covers, in the
    /// order given, checked against the `objects` the signature has.
    pub(super) fn commitments(&self, objects: usize) -> Result<Vec<(&str, &[usize])>, Error> {
        self.commitment_types
            .iter()
            .map(|(indication, positions)| {
                if !indication.qualifiers().is_empty() {
                    return Err(Error::CommitmentQualifierInXades);
                }
                let uri = indication
                    .commitment_type()
                    .uri()
                    .ok_or(Error::CommitmentTypeWithoutUri)?;
                for (i, &position) in positions.iter().enumerate() {
                    if position >= objects {
                        return Err(Error::CommitmentObjectOutOfRange { position, objects });
                    }
                    if positions[..i].contains(&position) {
                        return Err(Error::CommitmentObjectRepeated { position });
                    }
                }
                Ok((uri, positions.as_slice()))
            })
            .collect()
    }

    /// The canonicalization of what rades writes.
    pub(super) fn written_canonicalization(&self) -> Result<xml::Canonicalization, Error> {
        created(self.signature_canonicalization)
    }

    /// The canonicalization of the caller's XML content.
    pub(super) fn content_c14n(&self) -> Result<xml::Canonicalization, Error> {
        created(self.content_canonicalization)
    }
}

/// The ones with comments are never created.
pub(super) fn created(canonicalization: Canonicalization) -> Result<xml::Canonicalization, Error> {
    let method = match canonicalization {
        Canonicalization::Inclusive10 => xml::Method::Inclusive10,
        Canonicalization::Inclusive11 => xml::Method::Inclusive11,
        Canonicalization::Exclusive => xml::Method::Exclusive,
        _ => return Err(Error::CanonicalizationWithComments),
    };
    Ok(xml::Canonicalization::new(method, false))
}
