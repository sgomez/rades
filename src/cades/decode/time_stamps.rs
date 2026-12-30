//! The `content-time-stamp` and `signature-time-stamp` attributes.

use super::{Attribute, Defect, Signer, malformed};
use crate::ber::Element;
use crate::cms::{ID_CONTENT_TIME_STAMP, ID_SIGNATURE_TIME_STAMP};
use crate::time_stamp::TimeStampToken;
use crate::validation::certificates_of_other;
use crate::{Certificate, Error, ObjectIdentifier};

/// The values of a time-stamp attribute, in encoding order.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct TimeStamps {
    pub(crate) tokens: Vec<TimeStampToken>,
    /// The values that are not a time-stamp token, in BER.
    pub(crate) others: Vec<Vec<u8>>,
}

impl TimeStamps {
    /// The certificates that its values carry.
    pub(crate) fn certificates(&self) -> impl Iterator<Item = Certificate> {
        let tokens = self.tokens.iter().flat_map(TimeStampToken::certificates);
        let others = self.others.iter();
        let others = others.flat_map(|value| certificates_of_other(value));
        tokens.cloned().chain(others)
    }

    fn push(&mut self, value: Vec<u8>) -> Result<(), Error> {
        match TimeStampToken::read_attribute(&value) {
            Ok(token) => self.tokens.push(token),
            Err(Error::TimeStamp(_)) => self.others.push(value),
            Err(error) => return Err(error),
        }
        Ok(())
    }
}

pub(super) fn read(signers: &mut [Signer], defects: &mut Vec<Defect>) -> Result<(), Error> {
    for signer in signers {
        for value in values(&signer.signed_attributes, ID_CONTENT_TIME_STAMP, defects) {
            signer.content_time_stamps.push(value)?;
        }
        for value in values(
            &signer.unsigned_attributes,
            ID_SIGNATURE_TIME_STAMP,
            defects,
        ) {
            let element = Element::from_ber(&value).map_err(|e| malformed(&e))?;
            // Some programs wrap the token in an `OCTET STRING`.
            let token = element.octets().unwrap_or(value);
            signer.signature_time_stamps.push(token)?;
        }
        read(&mut signer.countersignatures, defects)?;
    }
    Ok(())
}

/// The value of each attribute of type `oid`; one without exactly one value is a defect.
fn values(
    attributes: &[Attribute],
    oid: ObjectIdentifier,
    defects: &mut Vec<Defect>,
) -> Vec<Vec<u8>> {
    let mut values = Vec::new();
    for attribute in attributes.iter().filter(|a| a.oid == oid) {
        match attribute.values() {
            [value] => values.push(value.clone()),
            _ => defects.push(Defect::MalformedAttribute { oid }),
        }
    }
    values
}
