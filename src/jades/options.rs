//! What a `JAdES` signature may carry beyond the members every B-B has.

use super::PostalAddress;
use crate::CommitmentTypeIndication;

/// Options of a `JAdES` signature; the default writes only what every B-B carries.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Options {
    unencoded_payload: bool,
    commitments: Vec<CommitmentTypeIndication>,
    place: Option<PostalAddress>,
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

    /// Writes the place of signing in `sigPl`.
    #[must_use]
    pub fn place(mut self, place: PostalAddress) -> Self {
        self.place = Some(place);
        self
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
