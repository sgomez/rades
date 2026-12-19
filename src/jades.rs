//! `JAdES` signatures (TS 119 182-1) over JWS (RFC 7515), read and written with a private JSON
//! engine (ADR-0007).

mod content;
mod defect;
mod etsi_u;
mod header;
mod operations;
mod options;
mod rewrite;
mod serialization;
mod sign;
mod signature;
mod types;
mod write;

pub use crate::json::JsonError;
pub use content::{Payload, Reference};
pub use defect::Defect;
pub use options::Options;
pub use sign::{PendingSignature, content_time_stamp_request, sign};
pub use signature::Signature;
pub use types::{
    Attributes, CertificateDigest, ClaimedTime, Commitment, Component, Encoding, Mechanism, Place,
    PolicyId, PolicyStore, Serialization, SignedData, TimeStamp,
};

use self::header::Header;
use self::serialization::Entry;
use crate::Error;
use crate::json;

/// How deep `cSig` nests before rades refuses.
const MAX_COUNTERSIGNATURE_DEPTH: usize = 8;

/// A JWS in any serialization, opened once.
#[derive(Debug, Clone)]
pub struct Jws {
    bytes: Vec<u8>,
    serialization: Serialization,
    encoded_payload: Option<Vec<u8>>,
    payload: Option<Vec<u8>>,
    signatures: Vec<Signature>,
    extra: Vec<(String, Vec<u8>)>,
    trailing_line_break: bool,
}

impl Jws {
    /// Reads a compact, flattened or general JWS.
    ///
    /// # Errors
    /// [`Error::Json`] on JSON that RFC 8259 refuses, [`Error::JwsBase64Url`] on a part that is
    /// not strict base64url, [`Error::NotJws`], [`Error::JwsHeaderOverlap`] and
    /// [`Error::UnknownCriticalHeader`] on a fault of RFC 7515 or RFC 7797, and
    /// [`Error::CountersignatureTooDeep`] past eight nested `cSig`.
    pub fn open(bytes: &[u8]) -> Result<Self, Error> {
        Self::open_at(bytes, 0)
    }

    fn open_at(bytes: &[u8], depth: usize) -> Result<Self, Error> {
        if depth > MAX_COUNTERSIGNATURE_DEPTH {
            return Err(Error::CountersignatureTooDeep);
        }
        let parts = serialization::split(bytes)?;
        let signatures = parts
            .entries
            .into_iter()
            .map(|entry| read(entry, depth))
            .collect::<Result<Vec<_>, _>>()?;
        let b64 = signatures.first().is_none_or(Signature::b64);
        if signatures.iter().any(|s| s.b64() != b64) {
            return Err(Error::NotJws("the signatures disagree on b64"));
        }
        let encoded_payload = parts.payload.filter(|p| !p.is_empty());
        let payload = match &encoded_payload {
            Some(text) if b64 => Some(
                std::str::from_utf8(text)
                    .ok()
                    .and_then(json::base64url)
                    .ok_or(Error::JwsBase64Url("payload"))?,
            ),
            other => other.clone(),
        };
        Ok(Self {
            bytes: bytes.to_vec(),
            serialization: parts.serialization,
            encoded_payload,
            payload,
            signatures,
            extra: parts.extra,
            trailing_line_break: parts.trailing_line_break,
        })
    }

    /// How it is written.
    #[must_use]
    pub fn serialization(&self) -> Serialization {
        self.serialization
    }

    /// The payload, decoded; none when it is detached, absent or empty.
    #[must_use]
    pub fn payload(&self) -> Option<&[u8]> {
        self.payload.as_deref()
    }

    /// The payload as found, base64url unless `b64` is false.
    #[must_use]
    pub fn encoded_payload(&self) -> Option<&[u8]> {
        self.encoded_payload.as_deref()
    }

    /// Its signatures, in order; countersignatures hang from them.
    #[must_use]
    pub fn signatures(&self) -> &[Signature] {
        &self.signatures
    }

    /// Top-level members RFC 7515 does not define, with their JSON.
    #[must_use]
    pub fn extra_members(&self) -> &[(String, Vec<u8>)] {
        &self.extra
    }

    /// Whether a compact JWS ends in CR or LF, which rades reads past.
    #[must_use]
    pub fn trailing_line_break(&self) -> bool {
        self.trailing_line_break
    }
}

fn read(entry: Entry, depth: usize) -> Result<Signature, Error> {
    let encoded_protected = entry.protected.unwrap_or_default();
    let (protected, protected_value) = if encoded_protected.is_empty() {
        (Vec::new(), None)
    } else {
        let text =
            json::base64url(&encoded_protected).ok_or(Error::JwsBase64Url("protected header"))?;
        let value = json::parse(&text)?;
        if value.members().is_none() {
            return Err(Error::NotJws("the protected header is not an object"));
        }
        (text, Some(value))
    };
    let unprotected = match entry.header {
        None => None,
        Some(text) => {
            let value = json::parse(&text)?;
            if value.members().is_none() {
                return Err(Error::NotJws("header is not an object"));
            }
            Some((text, value))
        }
    };
    let value = json::base64url(&entry.signature).ok_or(Error::JwsBase64Url("signature"))?;
    let protected_header = protected_value.as_ref().map(|value| Header {
        text: &protected,
        value,
    });
    let unprotected_header = unprotected
        .as_ref()
        .map(|(text, value)| Header { text, value });
    let mut defects = Vec::new();
    let facts = header::facts(protected_header, unprotected_header, &mut defects)?;
    let unsigned = etsi_u::read(unprotected_header, depth, &mut defects)?;
    Ok(Signature {
        encoded_protected,
        protected,
        protected_value,
        unprotected,
        value,
        extra: entry.extra,
        facts,
        etsi_u: unsigned.components,
        time_stamps: unsigned.time_stamps,
        policy_store: unsigned.policy_store,
        countersignatures: unsigned.countersignatures,
        defects,
    })
}
