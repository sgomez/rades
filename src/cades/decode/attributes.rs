//! Reading the attributes of a `SignerInfo`.

use der::asn1::ObjectIdentifier;
use der::{Decode, Encode, Tag};

use super::{Attribute, Defect};
use crate::ber;
use crate::cms::{ID_COMMITMENT_TYPE_INDICATION, read};
use crate::signature_policy::ID_SIGNATURE_POLICY_STORE;
use crate::{CommitmentTypeIndication, SignaturePolicyStore};

pub(super) fn commitment_types(
    attributes: &[x509_cert::attr::Attribute],
) -> der::Result<Vec<CommitmentTypeIndication>> {
    attributes
        .iter()
        .filter(|a| a.oid == ID_COMMITMENT_TYPE_INDICATION)
        .flat_map(|attribute| attribute.values.iter())
        .map(|value| CommitmentTypeIndication::from_der(&value.to_der()?))
        .collect()
}

/// What was read of the attribute of type `oid`, or `None` and a defect if it does not parse.
pub(super) fn tolerate<T, E>(
    oid: ObjectIdentifier,
    read: Result<Option<T>, E>,
    defects: &mut Vec<Defect>,
) -> Option<T> {
    read.unwrap_or_else(|_| {
        defects.push(Defect::MalformedAttribute { oid });
        None
    })
}

/// The value of the attribute of type `oid`, which must have exactly one.
pub(super) fn single_value<T: for<'a> Decode<'a, Error = der::Error>>(
    attributes: &[x509_cert::attr::Attribute],
    oid: ObjectIdentifier,
) -> der::Result<Option<T>> {
    single_der(attributes, oid)?
        .map(|der| T::from_der(&der))
        .transpose()
}

pub(super) fn single_der(
    attributes: &[x509_cert::attr::Attribute],
    oid: ObjectIdentifier,
) -> der::Result<Option<Vec<u8>>> {
    let Some(attribute) = attributes.iter().find(|a| a.oid == oid) else {
        return Ok(None);
    };
    match attribute.values.as_slice() {
        [value] => value.to_der().map(Some),
        _ => Err(Tag::Set.value_error().into()),
    }
}

pub(super) fn policy_store(
    attributes: &[read::UnsignedAttribute<'_>],
) -> ber::Result<Option<SignaturePolicyStore>> {
    let Some(attribute) = attributes
        .iter()
        .find(|a| a.oid == ID_SIGNATURE_POLICY_STORE)
    else {
        return Ok(None);
    };
    match attribute.values.as_slice() {
        [value] => value.decode().map(Some),
        _ => Err(ber::Error::Der(Tag::Set.value_error().into())),
    }
}

pub(super) fn signed_attributes_der(
    attributes: &[x509_cert::attr::Attribute],
) -> ber::Result<Option<Vec<u8>>> {
    if attributes.is_empty() {
        return Ok(None);
    }
    let mut encoded = attributes
        .iter()
        .map(Encode::to_der)
        .collect::<der::Result<Vec<_>>>()?;
    encoded.sort_unstable();
    ber::tlv(&[read::SET], &encoded.concat()).map(Some)
}

pub(super) fn signed_attributes(
    attributes: Vec<x509_cert::attr::Attribute>,
) -> der::Result<Vec<Attribute>> {
    attributes
        .into_iter()
        .map(|attribute| {
            Ok(Attribute {
                oid: attribute.oid,
                values: attribute
                    .values
                    .iter()
                    .map(Encode::to_der)
                    .collect::<der::Result<_>>()?,
            })
        })
        .collect()
}

pub(super) fn unsigned_attributes(attributes: &[read::UnsignedAttribute<'_>]) -> Vec<Attribute> {
    attributes
        .iter()
        .map(|attribute| Attribute {
            oid: attribute.oid,
            values: attribute.values.iter().map(|v| v.raw().to_vec()).collect(),
        })
        .collect()
}
