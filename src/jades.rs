//! `JAdES` signatures (TS 119 182-1) as JSON Web Signatures (RFC 7515), over a private JSON
//! engine that only inserts (ADR-0007).

mod attributes;
mod co_sign;
mod countersign;
mod create;
mod defect;
mod open;
mod options;
mod policy;
mod postal_address;
mod read;
mod rewrite;
mod sig_d;
mod signature_time_stamp;
mod time_stamps;
mod validate;

pub use create::{PendingSignature, content_time_stamp_request, sign};
pub use defect::Defect;
pub use open::Jws;
pub use options::Options;
pub use postal_address::PostalAddress;
pub use read::{CertificateDigest, ClaimedTime, Component, Encoding, Signature};
pub use sig_d::{Mechanism, Reference, SigD};

/// How the JWS is written (RFC 7515, section 7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Serialization {
    /// `protected.payload.signature`: one signature, without an unprotected header.
    Compact,
    /// One JSON object holding the members of its one signature.
    Flattened,
    /// One JSON object with an array of signatures, ready for co-signers.
    General,
}

/// What the JWS signs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Payload<'a> {
    /// Bytes the JWS carries, base64url-encoded.
    Attached(&'a [u8]),
    /// Bytes the caller keeps apart: signed, but left out of the JWS (RFC 7515, appendix F).
    Detached(&'a [u8]),
    /// Several documents under one `sigD`, each named by URI and given as bytes; rades never
    /// fetches a URI, and the JWS carries none of them.
    References {
        /// How `sigD` ties the signature to the documents.
        mechanism: Mechanism,
        /// The documents, in the order of `pars`.
        references: &'a [Reference<'a>],
    },
}
