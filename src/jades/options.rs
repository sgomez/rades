//! What a `JAdES` signature may carry beyond the members every B-B has.

use crate::CommitmentTypeIndication;
use crate::time_stamp::TimeStampToken;

/// Options of a `JAdES` signature; the default writes only what every B-B carries.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Options {
    unencoded_payload: bool,
    commitments: Vec<CommitmentTypeIndication>,
    content_time_stamps: Vec<TimeStampToken>,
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

    pub(super) fn commitments(&self) -> &[CommitmentTypeIndication] {
        &self.commitments
    }

    pub(super) fn is_unencoded_payload(&self) -> bool {
        self.unencoded_payload
    }
}
