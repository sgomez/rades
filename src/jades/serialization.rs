//! The three serializations of RFC 7515 §7, split into their parts without reading the headers.

use super::Serialization;
use crate::Error;
use crate::json::{self, Value};

/// One signature's parts, as found.
pub(super) struct Entry {
    pub(super) protected: Option<String>,
    pub(super) header: Option<Vec<u8>>,
    pub(super) signature: String,
    pub(super) extra: Vec<(String, Vec<u8>)>,
}

/// A JWS split into its parts.
pub(super) struct Parts {
    pub(super) serialization: Serialization,
    pub(super) payload: Option<Vec<u8>>,
    pub(super) entries: Vec<Entry>,
    pub(super) extra: Vec<(String, Vec<u8>)>,
    pub(super) trailing_line_break: bool,
}

const FLATTENED: [&str; 4] = ["payload", "protected", "header", "signature"];
const ENTRY: [&str; 3] = ["protected", "header", "signature"];

pub(super) fn split(bytes: &[u8]) -> Result<Parts, Error> {
    let first = bytes
        .iter()
        .find(|b| !matches!(b, b' ' | b'\t' | b'\n' | b'\r'));
    if first == Some(&b'{') || bytes.starts_with(b"\xEF\xBB\xBF") {
        json_serialization(bytes)
    } else {
        compact(bytes)
    }
}

fn compact(bytes: &[u8]) -> Result<Parts, Error> {
    let trimmed = bytes
        .iter()
        .rposition(|b| !matches!(b, b'\r' | b'\n'))
        .map_or(&bytes[..0], |last| &bytes[..=last]);
    let parts: Vec<&[u8]> = trimmed.split(|&b| b == b'.').collect();
    let [protected, payload, signature] = parts[..] else {
        return Err(Error::NotJws("not three parts joined by dots"));
    };
    let text = |part: &[u8]| {
        std::str::from_utf8(part)
            .map(str::to_owned)
            .map_err(|_| Error::NotJws("a compact part is not text"))
    };
    Ok(Parts {
        serialization: Serialization::Compact,
        payload: Some(payload.to_vec()),
        entries: vec![Entry {
            protected: Some(text(protected)?),
            header: None,
            signature: text(signature)?,
            extra: Vec::new(),
        }],
        extra: Vec::new(),
        trailing_line_break: trimmed.len() != bytes.len(),
    })
}

fn json_serialization(bytes: &[u8]) -> Result<Parts, Error> {
    let root = json::parse(bytes)?;
    if root.members().is_none() {
        return Err(Error::NotJws("not a json object"));
    }
    let payload = match root.get("payload") {
        None => None,
        Some(value) => Some(
            value
                .as_str()
                .ok_or(Error::NotJws("payload is not a string"))?
                .as_bytes()
                .to_vec(),
        ),
    };
    let (serialization, entries, known) = match root.get("signatures") {
        Some(signatures) => {
            if root.get("signature").is_some() {
                return Err(Error::NotJws("both signatures and signature"));
            }
            let entries = signatures
                .as_array()
                .ok_or(Error::NotJws("signatures is not an array"))?
                .iter()
                .map(|e| entry(bytes, e, &ENTRY))
                .collect::<Result<_, _>>()?;
            (
                Serialization::General,
                entries,
                &["payload", "signatures"][..],
            )
        }
        None => (
            Serialization::Flattened,
            vec![entry(bytes, &root, &FLATTENED)?],
            &FLATTENED[..],
        ),
    };
    Ok(Parts {
        serialization,
        payload,
        entries,
        extra: extra(bytes, &root, known),
        trailing_line_break: false,
    })
}

fn entry(bytes: &[u8], object: &Value, known: &[&str]) -> Result<Entry, Error> {
    if object.members().is_none() {
        return Err(Error::NotJws("a signature is not a json object"));
    }
    let string = |name: &'static str| -> Result<Option<String>, Error> {
        object
            .get(name)
            .map(|v| v.as_str().map(str::to_owned).ok_or(Error::NotJws(name)))
            .transpose()
    };
    let protected = string("protected")
        .map_err(|_| Error::NotJws("protected is not a string"))?
        .filter(|p| !p.is_empty());
    let signature = string("signature")
        .map_err(|_| Error::NotJws("signature is not a string"))?
        .ok_or(Error::NotJws("a signature has no signature member"))?;
    let header = object.get("header").map(|h| h.raw(bytes).to_vec());
    if protected.is_none() && header.is_none() {
        return Err(Error::NotJws(
            "a signature has neither protected nor header",
        ));
    }
    Ok(Entry {
        protected,
        header,
        signature,
        extra: extra(bytes, object, known),
    })
}

fn extra(bytes: &[u8], object: &Value, known: &[&str]) -> Vec<(String, Vec<u8>)> {
    object
        .members()
        .unwrap_or_default()
        .iter()
        .filter(|m| !known.contains(&m.name.as_str()))
        .map(|m| (m.name.clone(), m.value.raw(bytes).to_vec()))
        .collect()
}
