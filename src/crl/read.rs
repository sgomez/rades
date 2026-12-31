//! The parts of a `CertificateList`, borrowed from its bytes, so no entry is kept.

use std::time::Duration;

use der::{Decode, asn1::Int};
use x509_cert::ext::Extension;
use x509_cert::ext::pkix::CrlReason;
use x509_cert::time::Time;

use super::ID_REASON_CODE;
use crate::ber::{self, Element};

const INTEGER: u8 = 0x02;
const SEQUENCE: u8 = 0x30;
const UTC_TIME: u8 = 0x17;
const GENERALIZED_TIME: u8 = 0x18;
const EXPLICIT_0: u8 = 0xa0;

pub(super) struct Envelope<'a> {
    /// The `TBSCertList`, which the issuer signed.
    pub(super) tbs: Element<'a>,
    pub(super) version: Option<Element<'a>>,
    pub(super) signed_algorithm: Element<'a>,
    pub(super) issuer: Element<'a>,
    pub(super) this_update: Element<'a>,
    pub(super) next_update: Option<Element<'a>>,
    pub(super) revoked: Option<Element<'a>>,
    pub(super) extensions: Option<Element<'a>>,
    pub(super) algorithm: Element<'a>,
    pub(super) signature: Element<'a>,
}

impl<'a> Envelope<'a> {
    pub(super) fn read(input: &'a [u8]) -> ber::Result<Self> {
        let mut list = Element::from_ber(input)?.children(SEQUENCE)?;
        let tbs = list.read()?;
        let algorithm = list.read()?;
        let signature = list.read()?;
        list.finish()?;
        let mut fields = tbs.children(SEQUENCE)?;
        let version = fields.read_if(INTEGER)?;
        let signed_algorithm = fields.read()?;
        let issuer = fields.read()?;
        let this_update = fields.read()?;
        let next_update = match fields.read_if(UTC_TIME)? {
            Some(time) => Some(time),
            None => fields.read_if(GENERALIZED_TIME)?,
        };
        let revoked = fields.read_if(SEQUENCE)?;
        let extensions = match fields.read_if(EXPLICIT_0)? {
            Some(explicit) => {
                let mut explicit = explicit.children(EXPLICIT_0)?;
                let list = explicit.read()?;
                explicit.finish()?;
                Some(list)
            }
            None => None,
        };
        fields.finish()?;
        Ok(Self {
            tbs,
            version,
            signed_algorithm,
            issuer,
            this_update,
            next_update,
            revoked,
            extensions,
            algorithm,
            signature,
        })
    }

    /// The entries, in the order listed.
    pub(super) fn entries(&self) -> ber::Result<impl Iterator<Item = ber::Result<Entry<'a>>>> {
        let entries = self
            .revoked
            .map(|list| list.children(SEQUENCE))
            .transpose()?;
        Ok(entries
            .into_iter()
            .flatten()
            .map(|entry| entry.and_then(Entry::read)))
    }
}

pub(super) struct Entry<'a> {
    /// The contents of the `INTEGER`.
    pub(super) serial_number: &'a [u8],
    serial: Element<'a>,
    date: Element<'a>,
    extensions: Option<Element<'a>>,
}

impl<'a> Entry<'a> {
    fn read(element: Element<'a>) -> ber::Result<Self> {
        let mut fields = element.children(SEQUENCE)?;
        let serial = fields.read()?;
        let date = fields.read()?;
        let extensions = fields.read_if(SEQUENCE)?;
        fields.finish()?;
        Ok(Self {
            serial_number: serial.contents(),
            serial,
            date,
            extensions,
        })
    }

    /// The date, the reason and the extensions; fails on any of them that cannot be read.
    pub(super) fn decode(&self) -> ber::Result<(Duration, Option<CrlReason>, Vec<Extension>)> {
        Int::from_der(self.serial.raw())?;
        let date = time(self.date)?;
        let extensions = self.extensions.map(extensions).transpose()?;
        let extensions = extensions.unwrap_or_default();
        let reason = extensions
            .iter()
            .find(|extension| extension.extn_id == ID_REASON_CODE)
            .map(|extension| CrlReason::from_der(extension.extn_value.as_bytes()))
            .transpose()?;
        Ok((date, reason, extensions))
    }
}

pub(super) fn time(element: Element<'_>) -> ber::Result<Duration> {
    Ok(element.decode::<Time>()?.to_unix_duration())
}

/// A `SEQUENCE OF Extension` in which none is repeated.
pub(crate) fn extensions(element: Element<'_>) -> ber::Result<Vec<Extension>> {
    let extensions: Vec<Extension> = element.decode()?;
    for (index, extension) in extensions.iter().enumerate() {
        if extensions[..index]
            .iter()
            .any(|earlier| earlier.extn_id == extension.extn_id)
        {
            return Err(der::Error::from(der::ErrorKind::Failed).into());
        }
    }
    Ok(extensions)
}
