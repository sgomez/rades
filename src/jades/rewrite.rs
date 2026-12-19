//! Additions to a JWS that keep every byte already there (ADR-0007): the one rewrite is compact
//! or flattened into general, which copies every string and member as found.

use super::Serialization;
use crate::Error;
use crate::json::{self, string};

/// A JWS in general JSON, split where a new last signature goes.
#[derive(Debug, Clone)]
pub(super) struct Splice {
    before: Vec<u8>,
    after: Vec<u8>,
}

impl Splice {
    /// The JWS with `entry`, a signature's JSON object, in its place.
    pub(super) fn join(self, entry: &str) -> Vec<u8> {
        [self.before, entry.as_bytes().to_vec(), self.after].concat()
    }
}

/// Where `jws`, written as `serialization`, takes one more signature; a compact or flattened one
/// becomes general, the members of a flattened one but its signature's at the top level.
pub(super) fn add_signature(jws: &[u8], serialization: Serialization) -> Result<Splice, Error> {
    if serialization == Serialization::Compact {
        return from_compact(jws);
    }
    let root = json::parse(jws)?;
    if let Some(signatures) = root.get("signatures") {
        let end = signatures.span.end - 1;
        return Ok(Splice {
            before: [&jws[..end], b","].concat(),
            after: jws[end..].to_vec(),
        });
    }
    let members = root.member_texts(jws);
    let pick = |wanted: &dyn Fn(&str) -> bool| -> Vec<&[u8]> {
        members
            .iter()
            .filter(|(name, _)| wanted(name))
            .map(|(_, text)| *text)
            .collect()
    };
    let signature = |name: &str| ["protected", "header", "signature"].contains(&name);
    let payload = pick(&|name| name == "payload");
    let others = pick(&|name| name != "payload" && !signature(name));
    let mut before = b"{".to_vec();
    for text in payload {
        before.extend_from_slice(text);
        before.push(b',');
    }
    before.extend_from_slice(b"\"signatures\":[{");
    before.extend_from_slice(&pick(&signature).join(&b","[..]));
    before.extend_from_slice(b"},");
    let mut after = b"]".to_vec();
    for text in others {
        after.push(b',');
        after.extend_from_slice(text);
    }
    after.push(b'}');
    Ok(Splice { before, after })
}

fn from_compact(jws: &[u8]) -> Result<Splice, Error> {
    let [protected, payload, signature] = compact_parts(jws)?;
    let payload = payload_member(payload);
    let before = format!(
        "{{{payload}\"signatures\":[{{\"protected\":{},\"signature\":{}}},",
        string(protected),
        string(signature)
    );
    Ok(Splice {
        before: before.into_bytes(),
        after: b"]}".to_vec(),
    })
}

/// The protected header, payload and signature of a compact JWS, CR and LF after it dropped.
pub(super) fn compact_parts(jws: &[u8]) -> Result<[&str; 3], Error> {
    let end = jws
        .iter()
        .rposition(|b| !matches!(b, b'\r' | b'\n'))
        .map_or(0, |last| last + 1);
    let text = std::str::from_utf8(&jws[..end]).map_err(|_| Error::MalformedJws {
        reason: "compact jws is not base64url",
    })?;
    let [protected, payload, signature] = text.split('.').collect::<Vec<_>>()[..] else {
        return Err(Error::MalformedJws {
            reason: "compact jws has not three parts",
        });
    };
    Ok([protected, payload, signature])
}

/// A compact JWS as flattened JSON with `header`, a JSON object, as its unprotected header.
pub(super) fn flattened(jws: &[u8], header: &str) -> Result<Vec<u8>, Error> {
    let [protected, payload, signature] = compact_parts(jws)?;
    let payload = payload_member(payload);
    Ok(format!(
        "{{{payload}\"protected\":{},\"header\":{header},\"signature\":{}}}",
        string(protected),
        string(signature)
    )
    .into_bytes())
}

/// `"payload":…,` for a payload carried, nothing for a detached one.
fn payload_member(payload: &str) -> String {
    if payload.is_empty() {
        String::new()
    } else {
        format!("\"payload\":{},", string(payload))
    }
}
