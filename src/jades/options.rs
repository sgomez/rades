//! What the caller chooses beyond the payload, the certificate, the algorithm and the time.

use crate::time_stamp::TimeStampToken;
use crate::{
    Certificate, CommitmentTypeIndication, DigestAlgorithm, ExplicitPolicy, SignaturePolicyStore,
    SignerAttributesV2, SignerLocation,
};

/// `JAdES` options; `x5c` and `iat` are always written, protected.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Options {
    pub(super) content_type: Option<String>,
    pub(super) key_identifier: bool,
    pub(super) certificate_digest: Option<DigestAlgorithm>,
    pub(super) chain: Vec<Certificate>,
    pub(super) unencoded_payload: bool,
    pub(super) policy: Option<ExplicitPolicy>,
    pub(super) commitments: Vec<CommitmentTypeIndication>,
    pub(super) location: Option<SignerLocation>,
    pub(super) attributes: Option<SignerAttributesV2>,
    pub(super) content_time_stamp: Option<TimeStampToken>,
    pub(super) policy_store: Option<SignaturePolicyStore>,
}

impl Options {
    /// The media type of an attached payload, written as `cty` without `application/`.
    #[must_use]
    pub fn content_type(mut self, media_type: impl Into<String>) -> Self {
        self.content_type = Some(media_type.into());
        self
    }

    /// Writes `kid`: the base64 of the DER `IssuerSerial` of the signer's certificate.
    #[must_use]
    pub fn key_identifier(mut self, write: bool) -> Self {
        self.key_identifier = write;
        self
    }

    /// References the certificate with `x5t#o` under `algorithm` instead of `x5t#S256`.
    #[must_use]
    pub fn certificate_digest(mut self, algorithm: DigestAlgorithm) -> Self {
        self.certificate_digest = Some(algorithm);
        self
    }

    /// Certificates written in `x5c` after the signer's, in order.
    #[must_use]
    pub fn certificate_chain(mut self, chain: impl IntoIterator<Item = Certificate>) -> Self {
        self.chain = chain.into_iter().collect();
        self
    }

    /// Signs the payload as it is, with `b64` false (RFC 7797).
    #[must_use]
    pub fn unencoded_payload(mut self, unencoded: bool) -> Self {
        self.unencoded_payload = unencoded;
        self
    }

    /// Signs under an explicit signature policy, `sigPId`; its hash may not be SHA-1.
    #[must_use]
    pub fn signature_policy(mut self, policy: ExplicitPolicy) -> Self {
        self.policy = Some(policy);
        self
    }

    /// Adds a commitment type to `srCms`, named by its URI or else by its OID as a URN; a
    /// qualifier is refused when signing.
    #[must_use]
    pub fn commitment_type(mut self, indication: CommitmentTypeIndication) -> Self {
        self.commitments.push(indication);
        self
    }

    /// Where the signer signs, `sigPl`: up to three postal address lines, written as
    /// `streetAddress`, `addressRegion` and `postalCode`.
    #[must_use]
    pub fn signer_location(mut self, location: SignerLocation) -> Self {
        self.location = Some(location);
        self
    }

    /// The signer's claimed roles, `srAts`.
    #[must_use]
    pub fn signer_attributes(mut self, attributes: SignerAttributesV2) -> Self {
        self.attributes = Some(attributes);
        self
    }

    /// A content time stamp, `adoTst`, over what
    /// [`content_time_stamp_request`](super::content_time_stamp_request) asks.
    #[must_use]
    pub fn content_time_stamp(mut self, token: TimeStampToken) -> Self {
        self.content_time_stamp = Some(token);
        self
    }

    /// The policy document, `sigPSt` in `etsiU`; it needs the policy and a JSON serialization.
    #[must_use]
    pub fn signature_policy_store(mut self, store: SignaturePolicyStore) -> Self {
        self.policy_store = Some(store);
        self
    }
}
