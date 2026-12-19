//! What a `JAdES` signature may carry beyond the members every B-B has.

use crate::{ExplicitPolicy, SignaturePolicyStore};

/// Options of a `JAdES` signature; the default writes only what every B-B carries.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Options {
    unencoded_payload: bool,
    pub(super) signature_policy: Option<ExplicitPolicy>,
    pub(super) signature_policy_store: Option<SignaturePolicyStore>,
}

impl Options {
    /// Signs the payload as its own bytes, not base64url-encoded, with `b64:false` in `crit`
    /// (RFC 7797).
    #[must_use]
    pub fn unencoded_payload(mut self) -> Self {
        self.unencoded_payload = true;
        self
    }

    pub(super) fn is_unencoded_payload(&self) -> bool {
        self.unencoded_payload
    }

    /// The explicit signature policy the signer follows, written as `sigPId`.
    ///
    /// A policy named by both identifiers is written as `urn:oid` in `id` and the URI as an
    /// `spURI` qualifier. A zero hash says the hash is unknown, so the digest is left out.
    /// A `SPUserNotice` qualifier cannot be written, and signing with one is an error.
    #[must_use]
    pub fn signature_policy(mut self, policy: ExplicitPolicy) -> Self {
        self.signature_policy = Some(policy);
        self
    }

    /// The policy document, kept in the signature as the `sigPSt` component of `etsiU`.
    ///
    /// It needs a [`signature_policy`](Self::signature_policy) with a known hash that the
    /// document fits, and a flattened or general JWS, as the component goes in the unprotected
    /// header.
    #[must_use]
    pub fn signature_policy_store(mut self, store: SignaturePolicyStore) -> Self {
        self.signature_policy_store = Some(store);
        self
    }
}
