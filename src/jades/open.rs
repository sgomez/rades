//! A JWS in any serialization, read once into its payload and signatures (RFC 7515, section 7).

use base64ct::{Base64UrlUnpadded, Encoding as _};

use super::Serialization;
use super::read::{Header, Signature};
use crate::Error;
use crate::json::{self, Kind, Value};

/// A JWS as found: reading it says nothing about whether its signatures are valid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Jws {
    pub(super) source: Vec<u8>,
    pub(super) serialization: Serialization,
    pub(super) payload: Option<Vec<u8>>,
    pub(super) signatures: Vec<Signature>,
}

impl Jws {
    /// Reads a compact, flattened or general JWS; CR and LF after a compact one are ignored.
    ///
    /// # Errors
    /// - [`Error::Json`] if a JSON text in it is not strict RFC 8259.
    /// - [`Error::MalformedJws`] if it has not the members or parts of a JWS.
    /// - [`Error::InvalidBase64Url`] if a part is not strict base64url.
    /// - [`Error::NonStringPayload`] if the payload is not a string.
    /// - [`Error::UnknownCritical`] if `crit` names a parameter rades does not understand.
    /// - [`Error::RepeatedHeaderParameter`] if a name is in both headers of a signature.
    pub fn open(bytes: &[u8]) -> Result<Self, Error> {
        let (serialization, payload, signatures) = if bytes
            .first()
            .is_some_and(|b| is_base64url(*b) || *b == b'.')
        {
            compact(bytes)?
        } else {
            serialized_json(bytes)?
        };
        Ok(Self {
            source: bytes.to_vec(),
            serialization,
            payload,
            signatures,
        })
    }

    /// How the JWS is written.
    #[must_use]
    pub fn serialization(&self) -> Serialization {
        self.serialization
    }

    /// The payload, decoded unless `b64` is false; `None` when it is detached.
    #[must_use]
    pub fn payload(&self) -> Option<&[u8]> {
        self.payload.as_deref()
    }

    /// The signatures, in the order of the JWS.
    #[must_use]
    pub fn signatures(&self) -> &[Signature] {
        &self.signatures
    }
}

fn is_base64url(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'
}

pub(super) fn base64url(text: &str, part: &'static str) -> Result<Vec<u8>, Error> {
    Base64UrlUnpadded::decode_vec(text).map_err(|_| Error::InvalidBase64Url { part })
}

type Parts = (Serialization, Option<Vec<u8>>, Vec<Signature>);

fn compact(bytes: &[u8]) -> Result<Parts, Error> {
    let end = bytes
        .iter()
        .rposition(|b| !matches!(b, b'\r' | b'\n'))
        .map_or(0, |last| last + 1);
    let text = std::str::from_utf8(&bytes[..end]).map_err(|_| Error::MalformedJws {
        reason: "compact jws is not base64url",
    })?;
    let [protected, payload, value] = text.split('.').collect::<Vec<_>>()[..] else {
        return Err(Error::MalformedJws {
            reason: "compact jws has not three parts",
        });
    };
    let signature = Signature::new(Some(protected), None, value)?;
    let payload = (!payload.is_empty())
        .then(|| decode_payload(payload, &[&signature]))
        .transpose()?;
    Ok((Serialization::Compact, payload, vec![signature]))
}

fn serialized_json(bytes: &[u8]) -> Result<Parts, Error> {
    let root = json::parse(bytes)?;
    if root.as_object().is_none() {
        return Err(Error::MalformedJws {
            reason: "json jws is not an object",
        });
    }
    let (serialization, signatures) = match root.get("signatures") {
        Some(entries) => {
            if ["protected", "header", "signature"]
                .iter()
                .any(|name| root.get(name).is_some())
            {
                return Err(Error::MalformedJws {
                    reason: "general jws with members of a flattened one",
                });
            }
            let entries = entries.as_array().ok_or(Error::MalformedJws {
                reason: "signatures is not an array",
            })?;
            if entries.is_empty() {
                return Err(Error::MalformedJws {
                    reason: "signatures is empty",
                });
            }
            let signatures = entries
                .iter()
                .map(|entry| signature(bytes, entry))
                .collect::<Result<_, _>>()?;
            (Serialization::General, signatures)
        }
        None => (Serialization::Flattened, vec![signature(bytes, &root)?]),
    };
    let payload = match root.get("payload") {
        None => None,
        Some(payload) => {
            let text = payload.as_str().ok_or(Error::NonStringPayload)?;
            Some(decode_payload(
                text,
                &signatures.iter().collect::<Vec<_>>(),
            )?)
        }
    };
    Ok((serialization, payload, signatures))
}

/// The signature of a `{"cSig":…}` component: a compact JWS or a flattened one.
pub(super) fn countersignature(component: &[u8]) -> Result<Signature, Error> {
    let root = json::parse(component)?;
    let malformed = |reason| Error::MalformedJws { reason };
    let csig = root
        .get("cSig")
        .ok_or(malformed("csig component has no csig"))?;
    match &csig.kind {
        Kind::String(text) => Ok(compact(text.as_bytes())?.2.remove(0)),
        Kind::Object(_) if csig.get("signatures").is_some() => {
            Err(malformed("csig is a general jws"))
        }
        Kind::Object(_) => signature(component, csig),
        _ => Err(malformed("csig is neither a string nor an object")),
    }
}

fn signature(bytes: &[u8], members: &Value) -> Result<Signature, Error> {
    if members.as_object().is_none() {
        return Err(Error::MalformedJws {
            reason: "signature is not an object",
        });
    }
    let protected = match members.get("protected") {
        None => None,
        Some(value) => Some(value.as_str().ok_or(Error::MalformedJws {
            reason: "protected is not a string",
        })?),
    };
    let header = match members.get("header") {
        None => None,
        Some(value) if value.as_object().is_some() => {
            Some(Header::parse(bytes[value.span.clone()].to_vec())?)
        }
        Some(_) => {
            return Err(Error::MalformedJws {
                reason: "header is not an object",
            });
        }
    };
    let value = members
        .get("signature")
        .ok_or(Error::MalformedJws {
            reason: "signature has no value",
        })?
        .as_str()
        .ok_or(Error::MalformedJws {
            reason: "signature value is not a string",
        })?;
    Signature::new(protected, header, value)
}

/// The payload's bytes: its base64url decoded, or the text itself when `b64` is false
/// (RFC 7797), which every signature must agree on.
fn decode_payload(text: &str, signatures: &[&Signature]) -> Result<Vec<u8>, Error> {
    let encoded = signatures.iter().map(|s| s.b64()).collect::<Vec<_>>();
    if encoded.windows(2).any(|pair| pair[0] != pair[1]) {
        return Err(Error::MalformedJws {
            reason: "signatures disagree on b64",
        });
    }
    if encoded.first() == Some(&false) {
        Ok(text.as_bytes().to_vec())
    } else {
        base64url(text, "payload")
    }
}
