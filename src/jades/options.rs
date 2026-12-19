//! What a `JAdES` signature may carry beyond the members every B-B has.

use crate::{CommitmentTypeIndication, SignerAttributesV2};

/// Options of a `JAdES` signature; the default writes only what every B-B carries.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Options {
    unencoded_payload: bool,
    commitments: Vec<CommitmentTypeIndication>,
    signer_attributes: Option<SignerAttributesV2>,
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

    pub(super) fn commitments(&self) -> &[CommitmentTypeIndication] {
        &self.commitments
    }

    pub(super) fn is_unencoded_payload(&self) -> bool {
        self.unencoded_payload
    }
}
