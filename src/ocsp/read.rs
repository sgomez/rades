//! The structures of an `OCSPResponse`, in BER or DER.

use std::time::Duration;

use der::asn1::{Any, BitString};
use x509_cert::ext::Extension;
use x509_cert::ext::pkix::CrlReason;

use super::OcspError;
use super::response::{OcspEntry, OcspResponse, OcspStatus, ResponderId, Single};
use crate::ber::{self, Element, Elements};
use crate::{Certificate, ObjectIdentifier};

const ID_BASIC: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.1.1");
const SEQUENCE: u8 = 0x30;
const ENUMERATED: u8 = 0x0a;
const SUCCESSFUL: u8 = 0;
const EXPLICIT_0: u8 = 0xa0;
const EXPLICIT_1: u8 = 0xa1;
const EXPLICIT_2: u8 = 0xa2;
const GOOD: u8 = 0x80;
const REVOKED: u8 = 0xa1;
const UNKNOWN: u8 = 0x82;

impl OcspResponse {
    pub(super) fn read(input: &[u8]) -> Result<Self, OcspError> {
        let octets = response_octets(input).map_err(|e| malformed(&e))??;
        basic(input, &octets).map_err(|e| malformed(&e))
    }
}

/// The `response` octets of an `OCSPResponse`, which hold the `BasicOCSPResponse`.
fn response_octets(input: &[u8]) -> ber::Result<Result<Vec<u8>, OcspError>> {
    let mut fields = Element::from_ber(input)?.children(SEQUENCE)?;
    let status = fields.read()?;
    if status.tag() != ENUMERATED {
        return Err(invalid());
    }
    let code: u8 = match status.contents() {
        [code] => *code,
        _ => return Err(invalid()),
    };
    if code != SUCCESSFUL {
        fields.read_if(EXPLICIT_0)?;
        fields.finish()?;
        return Ok(Err(OcspError::Refused {
            status: code.into(),
        }));
    }
    let mut bytes = explicit(fields.read()?, EXPLICIT_0)?.children(SEQUENCE)?;
    fields.finish()?;
    let response_type: ObjectIdentifier = bytes.read()?.decode()?;
    let response = bytes.read()?.octets()?;
    bytes.finish()?;
    if response_type != ID_BASIC {
        return Ok(Err(OcspError::UnsupportedResponseType {
            response_type: response_type.to_string(),
        }));
    }
    Ok(Ok(response))
}

fn basic(input: &[u8], octets: &[u8]) -> ber::Result<OcspResponse> {
    let mut fields = Element::from_ber(octets)?.children(SEQUENCE)?;
    let data = fields.read()?;
    let algorithm = fields.read()?.decode()?;
    let signature: BitString = fields.read()?.decode()?;
    let mut certificates = Vec::new();
    if let Some(list) = fields.read_if(EXPLICIT_0)? {
        for certificate in explicit(list, EXPLICIT_0)?.children(SEQUENCE)? {
            certificates.push(Certificate::decode(certificate?.raw())?);
        }
    }
    fields.finish()?;

    let mut fields = data.children(SEQUENCE)?;
    if let Some(version) = fields.read_if(EXPLICIT_0)? {
        if explicit(version, EXPLICIT_0)?.decode::<u8>()? != 0 {
            return Err(invalid());
        }
    }
    let responder = responder(fields.read()?)?;
    let produced_at = time(fields.read()?)?;
    let singles = fields.read()?.children(SEQUENCE)?;
    let singles = singles
        .map(|element| element.and_then(single))
        .collect::<ber::Result<_>>()?;
    let extensions = extensions(&mut fields, EXPLICIT_1)?;
    fields.finish()?;

    Ok(OcspResponse {
        der: input.to_vec(),
        signed: data.raw().to_vec(),
        algorithm,
        signature: signature.as_bytes().ok_or_else(invalid)?.to_vec(),
        certificates,
        responder,
        produced_at,
        singles,
        extensions,
    })
}

fn responder(element: Element<'_>) -> ber::Result<ResponderId> {
    match element.tag() {
        EXPLICIT_1 => Ok(ResponderId::Name(explicit(element, EXPLICIT_1)?.decode()?)),
        _ => Ok(ResponderId::KeyHash(
            explicit(element, EXPLICIT_2)?.octets()?,
        )),
    }
}

fn single(element: Element<'_>) -> ber::Result<Single> {
    let mut fields = element.children(SEQUENCE)?;
    let cert_id = fields.read()?.decode()?;
    let status = status(fields.read()?)?;
    let this_update = time(fields.read()?)?;
    let next_update = fields
        .read_if(EXPLICIT_0)?
        .map(|next| explicit(next, EXPLICIT_0).and_then(time))
        .transpose()?;
    let extensions = extensions(&mut fields, EXPLICIT_1)?;
    fields.finish()?;
    Ok(Single {
        cert_id,
        entry: OcspEntry {
            status,
            this_update,
            next_update,
            extensions,
        },
    })
}

fn status(element: Element<'_>) -> ber::Result<OcspStatus> {
    match element.tag() {
        GOOD if element.contents().is_empty() => Ok(OcspStatus::Good),
        UNKNOWN if element.contents().is_empty() => Ok(OcspStatus::Unknown),
        _ => {
            let mut fields = element.children(REVOKED)?;
            let time = time(fields.read()?)?;
            let reason = fields
                .read_if(EXPLICIT_0)?
                .map(|reason| explicit(reason, EXPLICIT_0)?.decode::<CrlReason>())
                .transpose()?;
            fields.finish()?;
            Ok(OcspStatus::Revoked {
                time,
                reason: reason.map(Into::into),
            })
        }
    }
}

/// The only element inside an explicit tag.
fn explicit(element: Element<'_>, tag: u8) -> ber::Result<Element<'_>> {
    let mut inner = element.children(tag)?;
    let only = inner.read()?;
    inner.finish()?;
    Ok(only)
}

/// The extensions under `tag`, if the next field has it.
fn extensions(fields: &mut Elements<'_>, tag: u8) -> ber::Result<Vec<Extension>> {
    let list = fields.read_if(tag)?;
    let list = list.map(|list| explicit(list, tag).and_then(crate::crl::extensions));
    Ok(list.transpose()?.unwrap_or_default())
}

fn time(element: Element<'_>) -> ber::Result<Duration> {
    let value: Any = element.decode()?;
    Ok(crate::time_stamp::generalized_time(&value)?)
}

fn invalid() -> ber::Error {
    der::Error::from(der::ErrorKind::Failed).into()
}

fn malformed(error: &ber::Error) -> OcspError {
    OcspError::Malformed(error.to_string())
}
