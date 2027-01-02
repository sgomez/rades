//! What a signer may ask for beyond the signature algorithm and time.

use super::{CertificationLevel, Stamp};
use crate::Certificate;
use crate::cades::{self, Certificates};
use crate::{CommitmentTypeIndication, DigestAlgorithm, ExplicitPolicy, SignerAttributesV2};

/// Which field takes the signature.
#[derive(Debug, Clone, Default)]
pub(super) enum FieldChoice {
    #[default]
    FirstFree,
    New(String),
    Existing(String),
}

/// PAdES options beyond the signature algorithm and time.
///
/// What EN 319 142-1 forbids in a PDF signature has no option here.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct Options {
    pub(super) cades: cades::Options,
    pub(super) field: FieldChoice,
    pub(super) reason: Option<String>,
    pub(super) location: Option<String>,
    pub(super) contact_info: Option<String>,
    pub(super) name: Option<String>,
    pub(super) has_policy_or_commitment: bool,
    pub(super) time_stamp_allowance: usize,
    pub(super) certification: Option<CertificationLevel>,
    pub(super) stamp: Option<Stamp>,
}

impl Options {
    /// Names the new signature field; without it, the field is the first `SignatureN` that is
    /// not in use and that no earlier signature locks.
    ///
    /// It replaces [`Options::field`].
    ///
    /// Without a [`Stamp`], a new field has no appearance, which PDF/A-1 requires of every form field (ISO 19005-1,
    /// 6.9): to keep a PDF/A-1 file conformant, sign a field that has one with [`Options::field`].
    /// PDF/A-2, 3 and 4 do not ask for it.
    #[must_use]
    pub fn new_field(mut self, name: impl Into<String>) -> Self {
        self.field = FieldChoice::New(name.into());
        self
    }

    /// Signs the existing empty signature field with this full name, and leaves the rest of it as
    /// it was but for its appearance, if there is a [`Stamp`]; it replaces [`Options::new_field`].
    #[must_use]
    pub fn field(mut self, full_name: impl Into<String>) -> Self {
        self.field = FieldChoice::Existing(full_name.into());
        self
    }

    /// Certifies the PDF: the signature, which has to be its first, states what may change later.
    ///
    /// Phase 1 refuses a PDF with a signature or a document time stamp, and
    /// [`CertificationLevel::Unknown`].
    #[must_use]
    pub fn certify(mut self, level: CertificationLevel) -> Self {
        self.certification = Some(level);
        self
    }

    /// Makes the signature visible: without it, a new field is invisible.
    ///
    /// Next to [`Options::field`], it goes in the box that the field has.
    #[must_use]
    pub fn stamp(mut self, stamp: Stamp) -> Self {
        self.stamp = Some(stamp);
        self
    }

    /// Embeds these certificates next to the signer's, typically its chain.
    #[must_use]
    pub fn chain(mut self, chain: Vec<Certificate>) -> Self {
        self.cades = self.cades.certificates(Certificates::Chain(chain));
        self
    }

    /// As [`cades::Options::legacy_digests`].
    #[must_use]
    pub fn legacy_digests(mut self, digests: impl IntoIterator<Item = DigestAlgorithm>) -> Self {
        self.cades = self.cades.legacy_digests(digests);
        self
    }

    /// Writes the `/Reason` of the signature dictionary.
    ///
    /// EN 319 142-1 forbids it next to a signature policy or a commitment type: phase 1 refuses
    /// that combination.
    #[must_use]
    pub fn reason(mut self, reason: impl Into<String>) -> Self {
        self.reason = Some(reason.into());
        self
    }

    /// Writes the `/Location` of the signature dictionary.
    #[must_use]
    pub fn location(mut self, location: impl Into<String>) -> Self {
        self.location = Some(location.into());
        self
    }

    /// Writes the `/ContactInfo` of the signature dictionary.
    #[must_use]
    pub fn contact_info(mut self, contact: impl Into<String>) -> Self {
        self.contact_info = Some(contact.into());
        self
    }

    /// Writes the `/Name` of the signer in the signature dictionary.
    #[must_use]
    pub fn name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }

    /// Adds a `signer-attributes-v2` attribute with these claimed roles.
    #[must_use]
    pub fn claimed_roles<R: Into<String>>(mut self, roles: impl IntoIterator<Item = R>) -> Self {
        let attributes = SignerAttributesV2::claimed_roles(roles);
        self.cades = self.cades.signer_attributes(attributes);
        self
    }

    /// Adds a `signature-policy-identifier` attribute.
    #[must_use]
    pub fn signature_policy(mut self, policy: ExplicitPolicy) -> Self {
        self.cades = self.cades.signature_policy(policy);
        self.has_policy_or_commitment = true;
        self
    }

    /// Adds a `commitment-type-indication` attribute, one per signer: with more than one given,
    /// phase 1 refuses.
    #[must_use]
    pub fn commitment_type(mut self, indication: CommitmentTypeIndication) -> Self {
        self.cades = self.cades.commitment_type(indication);
        self.has_policy_or_commitment = true;
        self
    }

    /// Reserves this many bytes for time stamps, on top of the largest B-B that can come out; zero
    /// by default, which leaves no room for any.
    ///
    /// As a guide, a token of the test TSA, with its RSA-3072 certificate and no chain, takes about
    /// 1800 bytes. Tokens of real TSAs were not measured: ask yours for one, and leave room for a
    /// chain and a larger key.
    #[must_use]
    pub fn time_stamp_allowance(mut self, bytes: usize) -> Self {
        self.time_stamp_allowance = bytes;
        self
    }
}
