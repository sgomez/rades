//! The `content-time-stamp` and `signature-time-stamp` attributes.

use super::{Attribute, Signer, malformed};
use crate::ber::Element;
use crate::cms::{ID_CONTENT_TIME_STAMP, ID_SIGNATURE_TIME_STAMP};
use crate::time_stamp::TimeStampToken;
use crate::{Error, ObjectIdentifier};

/// The values of a time-stamp attribute, in encoding order.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct TimeStamps {
    pub(crate) tokens: Vec<TimeStampToken>,
    /// The values that are not a time-stamp token, in BER.
    pub(crate) others: Vec<Vec<u8>>,
}

impl TimeStamps {
    fn push(&mut self, value: Vec<u8>) -> Result<(), Error> {
        match TimeStampToken::read_attribute(&value) {
            Ok(token) => self.tokens.push(token),
            Err(Error::TimeStamp(_)) => self.others.push(value),
            Err(error) => return Err(error),
        }
        Ok(())
    }
}

pub(super) fn read(signers: &mut [Signer]) -> Result<(), Error> {
    for signer in signers {
        for value in values(&signer.signed_attributes, ID_CONTENT_TIME_STAMP)? {
            signer.content_time_stamps.push(value)?;
        }
        for value in values(&signer.unsigned_attributes, ID_SIGNATURE_TIME_STAMP)? {
            let element = Element::from_ber(&value).map_err(|e| malformed(&e))?;
            // Some programs wrap the token in an `OCTET STRING`.
            let token = element.octets().unwrap_or(value);
            signer.signature_time_stamps.push(token)?;
        }
        read(&mut signer.countersignatures)?;
    }
    Ok(())
}

/// The value of each attribute of type `oid`.
fn values(attributes: &[Attribute], oid: ObjectIdentifier) -> Result<Vec<Vec<u8>>, Error> {
    let name = if oid == ID_CONTENT_TIME_STAMP {
        "content-time-stamp"
    } else {
        "signature-time-stamp"
    };
    attributes
        .iter()
        .filter(|a| a.oid == oid)
        .map(|attribute| match attribute.values() {
            [value] => Ok(value.clone()),
            _ => Err(Error::MalformedSignature(format!(
                "{name} does not have exactly one value"
            ))),
        })
        .collect()
}
