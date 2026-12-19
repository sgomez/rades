//! The `etsiU` header: every component kept as found, the ones rades knows also read.

use super::header::{Header, time_stamp};
use super::{Component, Defect, Encoding, Jws, PolicyStore, Signature, TimeStamp};
use crate::Error;
use crate::json::{self, Kind, Value};

/// What `etsiU` holds.
#[derive(Default)]
pub(super) struct Unsigned {
    pub(super) components: Vec<Component>,
    pub(super) time_stamps: Vec<TimeStamp>,
    pub(super) policy_store: Option<PolicyStore>,
    pub(super) countersignatures: Vec<Signature>,
}

pub(super) fn read(
    header: Option<Header>,
    depth: usize,
    defects: &mut Vec<Defect>,
) -> Result<Unsigned, Error> {
    let mut unsigned = Unsigned::default();
    let Some(header) = header else {
        return Ok(unsigned);
    };
    let Some(etsi_u) = header.value.get("etsiU") else {
        return Ok(unsigned);
    };
    let Some(elements) = etsi_u.as_array() else {
        defects.push(Defect::EtsiUNotArray);
        return Ok(unsigned);
    };
    if elements.is_empty() {
        defects.push(Defect::EtsiUEmpty);
    }
    for (index, element) in elements.iter().enumerate() {
        let (encoding, json) = match &element.kind {
            Kind::String(text) => (
                Encoding::Base64Url,
                json::base64url(text).ok_or(Error::JwsBase64Url("an etsiU component"))?,
            ),
            Kind::Object(_) => (Encoding::Clear, element.raw(header.text).to_vec()),
            _ => {
                defects.push(Defect::Component {
                    index,
                    reason: "not a string or an object",
                });
                continue;
            }
        };
        let raw = match &element.kind {
            Kind::String(text) => text.as_bytes().to_vec(),
            _ => json.clone(),
        };
        let value = json::parse(&json)?;
        let name = if let Some([member]) = value.members() {
            let found = known(&json, &member.name, &member.value, depth, &mut unsigned);
            if let Err(reason) = found? {
                defects.push(Defect::Component { index, reason });
            }
            Some(member.name.clone())
        } else {
            defects.push(Defect::Component {
                index,
                reason: "not an object of one member",
            });
            None
        };
        unsigned.components.push(Component {
            name,
            encoding,
            raw,
            json,
        });
    }
    let first = unsigned.components.first().map(|c| c.encoding);
    if unsigned
        .components
        .iter()
        .any(|c| Some(c.encoding) != first)
    {
        defects.push(Defect::EtsiUMixed);
    }
    Ok(unsigned)
}

fn known(
    text: &[u8],
    name: &str,
    value: &Value,
    depth: usize,
    unsigned: &mut Unsigned,
) -> Result<Result<(), &'static str>, Error> {
    match name {
        "sigTst" => Ok(time_stamp(value).map(|t| unsigned.time_stamps.push(t))),
        "sigPSt" => Ok(policy_store(text, value).map(|p| unsigned.policy_store = Some(p))),
        "cSig" => {
            let bytes = match &value.kind {
                Kind::String(compact) => compact.as_bytes(),
                Kind::Object(_) => value.raw(text),
                _ => return Ok(Err("cSig is not a string or an object")),
            };
            let jws = Jws::open_at(bytes, depth + 1)?;
            unsigned.countersignatures.extend(jws.signatures);
            Ok(Ok(()))
        }
        _ => Ok(Ok(())),
    }
}

fn policy_store(text: &[u8], value: &Value) -> Result<PolicyStore, &'static str> {
    if value.members().is_none() {
        return Err("sigPSt is not an object");
    }
    Ok(PolicyStore {
        document: value
            .get("sigPolDoc")
            .map(|d| {
                d.as_str()
                    .and_then(json::base64)
                    .ok_or("sigPolDoc is not base64")
            })
            .transpose()?,
        json: value.raw(text).to_vec(),
    })
}
