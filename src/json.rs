//! The least of JSON that JAdES needs: strict RFC 8259 that keeps the bytes of every value, and
//! insertion that never serializes them again (ADR-0007).

mod error;
pub(crate) mod insert;
mod parse;
mod value;

use std::ops::Range;

use base64ct::{Base64, Base64UrlUnpadded, Encoding as _};

pub use error::JsonError;
pub(crate) use parse::parse;

/// Arrays and objects inside one another.
const MAX_DEPTH: usize = 128;

/// A value and the bytes it spans in the text it was parsed from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Value {
    pub(crate) span: Range<usize>,
    pub(crate) kind: Kind,
}

/// What a value is; a number keeps only its span.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Kind {
    Null,
    Bool(bool),
    Number,
    String(String),
    Array(Vec<Value>),
    Object(Vec<Member>),
}

/// A member of an object, in the order written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Member {
    pub(crate) name: String,
    pub(crate) value: Value,
}

/// Strict base64url: unpadded, URL alphabet, canonical trailing bits.
pub(crate) fn base64url(text: &str) -> Option<Vec<u8>> {
    Base64UrlUnpadded::decode_vec(text).ok()
}

/// Strict base64 with padding, as `x5c` and time stamp tokens carry.
pub(crate) fn base64(text: &str) -> Option<Vec<u8>> {
    Base64::decode_vec(text).ok()
}

/// Unpadded base64url.
#[cfg_attr(not(test), expect(dead_code, reason = "the signer writes it"))]
pub(crate) fn to_base64url(bytes: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(bytes)
}

#[cfg(test)]
mod tests;
