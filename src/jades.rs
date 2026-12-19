//! `JAdES` signatures (TS 119 182-1) as JSON Web Signatures (RFC 7515), over a private JSON
//! engine that only inserts (ADR-0007).

mod create;
mod defect;
mod open;
mod options;
mod policy;
mod postal_address;
mod read;

pub use create::{PendingSignature, sign};
pub use defect::Defect;
pub use open::Jws;
pub use options::Options;
pub use postal_address::PostalAddress;
pub use read::{CertificateDigest, ClaimedTime, Component, Encoding, Signature};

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
}
