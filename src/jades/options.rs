//! What a `JAdES` signature may carry beyond the members every B-B has.

use super::PostalAddress;
use crate::time_stamp::TimeStampToken;
use crate::{Certificate, CommitmentTypeIndication, DigestAlgorithm, SignerAttributesV2};

/// Options of a `JAdES` signature; the default writes only what every B-B carries.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Options {
    unencoded_payload: bool,
    commitments: Vec<CommitmentTypeIndication>,
    signer_attributes: Option<SignerAttributesV2>,
    content_time_stamps: Vec<TimeStampToken>,
    place: Option<PostalAddress>,
    key_identifier: bool,
    x5t_o: Option<DigestAlgorithm>,
    chain: Vec<Certificate>,
    content_type: Option<String>,
}

impl Options {
    /// Signs the payload as its own bytes, not base64url-encoded, with `b64:false` in `crit`
    /// (RFC 7797).
    #[must_use]
    pub fn unencoded_payload(mut self) -> Self {
        self.unencoded_payload = true;
        self
    }

    /// Adds a commitment type to `srCms`, after those already given; a qualifier is refused when
    /// signing, as TS 119 182-1 defines JSON ones and rades's are DER.
    #[must_use]
    pub fn commitment(mut self, commitment: CommitmentTypeIndication) -> Self {
        self.commitments.push(commitment);
        self
    }

    /// Writes the signer's roles in `srAts`: claimed roles as text, certified attributes as
    /// X.509 attribute certificates; signed assertions and other claimed attributes are refused
    /// when signing.
    #[must_use]
    pub fn signer_attributes(mut self, attributes: SignerAttributesV2) -> Self {
        self.signer_attributes = Some(attributes);
        self
    }

    pub(super) fn signer_attributes_ref(&self) -> Option<&SignerAttributesV2> {
        self.signer_attributes.as_ref()
    }

    /// Adds a content time stamp to `adoTst`, which proves the payload existed before the signature;
    /// the token of [`content_time_stamp_request`](super::content_time_stamp_request) comes from
    /// [`TimeStampRequest::check`](crate::time_stamp::TimeStampRequest::check). Signing refuses a
    /// token that is not over the payload.
    #[must_use]
    pub fn content_time_stamp(mut self, token: TimeStampToken) -> Self {
        self.content_time_stamps.push(token);
        self
    }

    pub(super) fn content_time_stamps(&self) -> &[TimeStampToken] {
        &self.content_time_stamps
    }

    /// Writes the place of signing in `sigPl`.
    #[must_use]
    pub fn place(mut self, place: PostalAddress) -> Self {
        self.place = Some(place);
        self
    }

    /// Writes `kid` as the base64 of the signer certificate's DER `IssuerSerial`.
    #[must_use]
    pub fn key_identifier(mut self) -> Self {
        self.key_identifier = true;
        self
    }

    /// Writes `x5t#o` with `digest` instead of `x5t#S256`.
    #[must_use]
    pub fn x5t_o(mut self, digest: DigestAlgorithm) -> Self {
        self.x5t_o = Some(digest);
        self
    }

    /// Adds the certificates that follow the signer's in `x5c`, in the order given.
    #[must_use]
    pub fn certificate_chain(mut self, chain: impl IntoIterator<Item = Certificate>) -> Self {
        self.chain.extend(chain);
        self
    }

    /// Writes `cty`, the media type of the payload.
    #[must_use]
    pub fn content_type(mut self, media_type: impl Into<String>) -> Self {
        self.content_type = Some(media_type.into());
        self
    }

    pub(super) fn has_key_identifier(&self) -> bool {
        self.key_identifier
    }

    pub(super) fn certificate_digest(&self) -> Option<DigestAlgorithm> {
        self.x5t_o
    }

    pub(super) fn chain(&self) -> &[Certificate] {
        &self.chain
    }

    pub(super) fn media_type(&self) -> Option<&str> {
        self.content_type.as_deref()
    }

    pub(super) fn place_of_signing(&self) -> Option<&PostalAddress> {
        self.place.as_ref()
    }

    pub(super) fn commitments(&self) -> &[CommitmentTypeIndication] {
        &self.commitments
    }

    pub(super) fn with_unencoded_payload(mut self, unencoded: bool) -> Self {
        self.unencoded_payload = unencoded;
        self
    }

    pub(super) fn is_unencoded_payload(&self) -> bool {
        self.unencoded_payload
    }
}
