//! `srAts`: claimed and certified roles of the shared `SignerAttributesV2` (TS 119 182-1,
//! section 5.2.5).

use base64ct::{Base64, Encoding as _};

use crate::ber::{self, Element};
use crate::json::{Value, array, object, string};
use crate::{Error, SignerAttributesV2};

const SEQUENCE: u8 = 0x30;
const TEXT: &str = "text/plain";

/// `srAts`; the claimed roles as text and each certified attribute as an `x509AttrCert`.
pub(super) fn write(attributes: &SignerAttributesV2) -> Result<String, Error> {
    if attributes.has_unwritable_parts() {
        return Err(Error::UnsupportedSignerAttributes);
    }
    let certified = attributes
        .certified_attributes()
        .map(certified)
        .transpose()?;
    if attributes.roles().is_empty() && certified.is_none() {
        return Err(Error::NoClaimedRoles);
    }
    let mut members = Vec::new();
    if let Some(certified) = certified {
        members.push(("certified", certified));
    }
    if !attributes.roles().is_empty() {
        if attributes.roles().iter().any(String::is_empty) {
            return Err(Error::EmptyText { field: "role" });
        }
        let roles = attributes.roles().iter().map(|role| string(role));
        members.push((
            "claimed",
            array([object([
                ("mediaType", string(TEXT)),
                ("encoding", string("binary")),
                ("qVals", array(roles)),
            ])]),
        ));
    }
    Ok(object(members))
}

fn certified(der: &[u8]) -> Result<String, Error> {
    let refused = |_| Error::UnsupportedSignerAttributes;
    let items = Element::from_ber(der)
        .and_then(|list| list.children(SEQUENCE))
        .map_err(refused)?;
    let items = items
        .map(|item| {
            let item = item.map_err(refused)?;
            if item.tag() != SEQUENCE {
                return Err(Error::UnsupportedSignerAttributes);
            }
            let der = item.to_der().map_err(refused)?;
            Ok(object([(
                "x509AttrCert",
                object([("val", string(&Base64::encode_string(&der)))]),
            )]))
        })
        .collect::<Result<Vec<_>, Error>>()?;
    Ok(array(items))
}

/// The attributes of `srAts` where they convert without loss; `None` if a member is outside what
/// [`write`] makes, so that none is dropped.
pub(super) fn read(value: &Value) -> Option<SignerAttributesV2> {
    let members = value.as_object()?;
    if members.is_empty()
        || members
            .iter()
            .any(|(name, _)| name != "claimed" && name != "certified")
    {
        return None;
    }
    let roles = match value.get("claimed") {
        Some(claimed) => claimed_roles(claimed)?,
        None => Vec::new(),
    };
    let attributes = SignerAttributesV2::claimed_roles(roles);
    Some(match value.get("certified") {
        Some(certified) => attributes.with_certified_attributes(certified_list(certified)?),
        None => attributes,
    })
}

fn claimed_roles(claimed: &Value) -> Option<Vec<String>> {
    let mut roles = Vec::new();
    let entries = claimed.as_array().filter(|entries| !entries.is_empty())?;
    for entry in entries {
        if entry.get("mediaType")?.as_str()? != TEXT
            || !only(entry, &["mediaType", "encoding", "qVals"])
        {
            return None;
        }
        let values = entry.get("qVals")?.as_array().filter(|v| !v.is_empty())?;
        for role in values {
            roles.push(role.as_str()?.to_owned());
        }
    }
    Some(roles)
}

fn certified_list(certified: &Value) -> Option<Vec<u8>> {
    let entries = certified.as_array().filter(|entries| !entries.is_empty())?;
    let mut items = Vec::new();
    for entry in entries {
        if !only(entry, &["x509AttrCert"]) {
            return None;
        }
        let cert = entry.get("x509AttrCert")?;
        if !only(cert, &["val"]) {
            return None;
        }
        let der = Base64::decode_vec(cert.get("val")?.as_str()?).ok()?;
        let element = Element::from_ber(&der).ok()?;
        if element.tag() != SEQUENCE {
            return None;
        }
        items.extend(element.to_der().ok()?);
    }
    ber::tlv(&[SEQUENCE], &items).ok()
}

fn only(value: &Value, names: &[&str]) -> bool {
    value.as_object().is_some_and(|members| {
        members
            .iter()
            .all(|(name, _)| names.contains(&name.as_str()))
    })
}
