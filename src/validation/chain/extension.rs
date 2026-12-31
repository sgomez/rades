//! The extensions about names and policies, read element by element: `x509-cert` does not decode
//! every form of name nor every number.

use der::asn1::ObjectIdentifier;

use crate::Certificate;
use crate::ber::{Element, Error, Result};
use crate::validation::PathRule;

/// What `parse` reads in the extension `id` of `certificate`, `None` if it does not have it.
pub(super) fn read<T>(
    certificate: &Certificate,
    id: ObjectIdentifier,
    parse: impl FnOnce(Element<'_>) -> Result<T>,
) -> std::result::Result<Option<T>, PathRule> {
    let extensions = certificate.inner().tbs_certificate().extensions();
    let mut found = extensions
        .into_iter()
        .flatten()
        .filter(|extension| extension.extn_id == id);
    let Some(extension) = found.next() else {
        return Ok(None);
    };
    let parsed = Element::from_ber(extension.extn_value.as_bytes()).and_then(parse);
    match (parsed, found.next()) {
        (Ok(parsed), None) => Ok(Some(parsed)),
        _ => Err(PathRule::MalformedExtension { extension: id }),
    }
}

/// The contents of `element`, which must have the tag `expected`.
pub(super) fn contents<'a>(element: &Element<'a>, expected: u8) -> Result<&'a [u8]> {
    let actual = element.tag();
    if actual == expected {
        Ok(element.contents())
    } else {
        Err(Error::UnexpectedTag { expected, actual })
    }
}
