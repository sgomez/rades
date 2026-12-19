//! Additions to a JWS that keep every byte already there (ADR-0007): an `etsiU` component, a
//! signature; a compact JWS is first written as flattened, and a flattened one as general.

use super::write::{component, object};
use crate::Error;
use crate::cades::SignerPath;
use crate::json::insert::{insert_element, insert_member, replace, string};
use crate::json::{self, Value, to_base64url};

const LINE_BREAKS: [u8; 2] = *b"\r\n";

fn is_compact(jws: &[u8]) -> bool {
    jws.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{')
}

/// The three parts of a compact JWS, without a trailing line break.
fn compact_parts(jws: &[u8]) -> Result<[&[u8]; 3], Error> {
    let end = jws
        .iter()
        .rposition(|b| !LINE_BREAKS.contains(b))
        .map_or(0, |last| last + 1);
    let parts: Vec<&[u8]> = jws[..end].split(|&b| b == b'.').collect();
    parts
        .try_into()
        .map_err(|_| Error::NotJws("not three parts joined by dots"))
}

fn json_string(bytes: &[u8]) -> Result<String, Error> {
    std::str::from_utf8(bytes)
        .map(string)
        .map_err(|_| Error::UnencodedPayload("a json serialization needs utf-8"))
}

/// The members of a compact JWS's signature, `header` added, and its payload member if any.
fn from_compact(jws: &[u8], header: Option<&str>) -> Result<(String, Option<String>), Error> {
    let [protected, payload, signature] = compact_parts(jws)?;
    let header = header.map_or_else(String::new, |h| format!(",\"header\":{h}"));
    let members = format!(
        "\"protected\":{}{header},\"signature\":{}",
        json_string(protected)?,
        json_string(signature)?
    );
    let payload = (!payload.is_empty())
        .then(|| json_string(payload).map(|p| format!("\"payload\":{p}")))
        .transpose()?;
    Ok((members, payload))
}

/// `jws` with `entry`, a signature's JSON object, last in its signatures: general serialization.
pub(super) fn add_signature(jws: &[u8], entry: &str) -> Result<Vec<u8>, Error> {
    if is_compact(jws) {
        let (members, payload) = from_compact(jws, None)?;
        let payload = payload.map_or_else(String::new, |p| format!("{p},"));
        return Ok(format!("{{{payload}\"signatures\":[{{{members}}},{entry}]}}").into_bytes());
    }
    let root = json::parse(jws)?;
    if let Some(signatures) = root.get("signatures") {
        return insert_element(jws, signatures, entry)
            .ok_or(Error::NotJws("signatures is not an array"));
    }
    let raw = |name: &str| root.get(name).map(|v| v.raw(jws));
    let mut members = Vec::new();
    for name in ["protected", "header", "signature"] {
        if let Some(value) = raw(name) {
            members.push(format!("{}:{}", string(name), text(value)?));
        }
    }
    let mut top = Vec::new();
    if let Some(payload) = raw("payload") {
        top.push(format!("\"payload\":{}", text(payload)?));
    }
    top.push(format!(
        "\"signatures\":[{{{}}},{entry}]",
        members.join(",")
    ));
    for member in root.members().unwrap_or_default() {
        if !["payload", "protected", "header", "signature"].contains(&member.name.as_str()) {
            top.push(format!(
                "{}:{}",
                string(&member.name),
                text(member.value.raw(jws))?
            ));
        }
    }
    Ok(format!("{{{}}}", top.join(",")).into_bytes())
}

fn text(bytes: &[u8]) -> Result<&str, Error> {
    std::str::from_utf8(bytes).map_err(|_| Error::NotJws("not utf-8"))
}

/// `jws` with the `etsiU` component `{name: value}` last in the signature at `path`.
pub(super) fn add_component(
    jws: &[u8],
    path: &SignerPath,
    name: &str,
    value: &str,
) -> Result<Vec<u8>, Error> {
    let (signer, countersignatures) = path.steps();
    at(jws, signer, countersignatures, name, value)
}

fn not_found(signer: usize, signers: usize) -> Error {
    Error::SignerNotFound { signer, signers }
}

fn at(
    jws: &[u8],
    signature: usize,
    rest: &[usize],
    name: &str,
    value: &str,
) -> Result<Vec<u8>, Error> {
    if is_compact(jws) {
        if signature != 0 {
            return Err(not_found(signature, 1));
        }
        if let Some(&countersignature) = rest.first() {
            return Err(not_found(countersignature, 0));
        }
        let etsi_u = format!("[{}]", component(name, value, false));
        let header = object([("etsiU", etsi_u)]);
        let (members, payload) = from_compact(jws, Some(&header))?;
        let payload = payload.map_or_else(String::new, |p| format!("{p},"));
        return Ok(format!("{{{payload}{members}}}").into_bytes());
    }
    let root = json::parse(jws)?;
    let entry = match root.get("signatures") {
        Some(signatures) => {
            let signatures = signatures.as_array().unwrap_or_default();
            signatures
                .get(signature)
                .ok_or(not_found(signature, signatures.len()))?
        }
        None if signature == 0 => &root,
        None => return Err(not_found(signature, 1)),
    };
    match rest.split_first() {
        None => insert(jws, entry, name, value),
        Some((&countersignature, rest)) => nested(jws, entry, countersignature, rest, name, value),
    }
}

fn insert(jws: &[u8], entry: &Value, name: &str, value: &str) -> Result<Vec<u8>, Error> {
    let malformed = Error::NotJws("header or etsiU is not as rades reads it");
    let Some(header) = entry.get("header") else {
        let etsi_u = format!("[{}]", component(name, value, false));
        return insert_member(jws, entry, "header", &object([("etsiU", etsi_u)])).ok_or(malformed);
    };
    let Some(etsi_u) = header.get("etsiU") else {
        let etsi_u = format!("[{}]", component(name, value, false));
        return insert_member(jws, header, "etsiU", &etsi_u).ok_or(malformed);
    };
    let clear = etsi_u
        .as_array()
        .and_then(<[Value]>::first)
        .is_some_and(|first| first.members().is_some());
    insert_element(jws, etsi_u, &component(name, value, clear)).ok_or(malformed)
}

/// The `cSig` components of `entry`, each with the number of signatures of its JWS.
fn countersignatures(jws: &[u8], entry: &Value) -> Result<Vec<(Value, String, Value)>, Error> {
    let elements = entry
        .get("header")
        .and_then(|h| h.get("etsiU"))
        .and_then(Value::as_array)
        .unwrap_or_default();
    let mut found = Vec::new();
    for element in elements {
        let decoded = match element.as_str() {
            Some(encoded) => String::from_utf8(
                json::base64url(encoded).ok_or(Error::JwsBase64Url("an etsiU component"))?,
            )
            .map_err(|_| Error::NotJws("an etsiU component is not utf-8"))?,
            None => text(element.raw(jws))?.to_owned(),
        };
        let component = json::parse(decoded.as_bytes())?;
        if let Some(c_sig) = component.get("cSig") {
            found.push((element.clone(), decoded.clone(), c_sig.clone()));
        }
    }
    Ok(found)
}

fn signature_count(jws: &[u8]) -> Result<usize, Error> {
    if is_compact(jws) {
        return Ok(1);
    }
    let root = json::parse(jws)?;
    Ok(root
        .get("signatures")
        .and_then(Value::as_array)
        .map_or(1, <[Value]>::len))
}

fn nested(
    jws: &[u8],
    entry: &Value,
    position: usize,
    rest: &[usize],
    name: &str,
    value: &str,
) -> Result<Vec<u8>, Error> {
    let mut seen = 0;
    for (element, decoded, c_sig) in countersignatures(jws, entry)? {
        let inner = match c_sig.as_str() {
            Some(compact) => compact.as_bytes().to_vec(),
            None => c_sig.raw(decoded.as_bytes()).to_vec(),
        };
        let count = signature_count(&inner)?;
        if position >= seen + count {
            seen += count;
            continue;
        }
        let changed = at(&inner, position - seen, rest, name, value)?;
        let changed = if is_compact(&changed) {
            json_string(&changed)?.into_bytes()
        } else {
            changed
        };
        let component = replace(decoded.as_bytes(), &c_sig, &changed);
        let element_text = if element.as_str().is_some() {
            string(&to_base64url(&component)).into_bytes()
        } else {
            component
        };
        return Ok(replace(jws, &element, &element_text));
    }
    Err(not_found(position, seen))
}
