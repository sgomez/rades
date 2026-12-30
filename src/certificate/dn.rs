//! The attributes of a distinguished name, as strings.

use std::fmt::Write as _;

use der::asn1::{Any, ObjectIdentifier};
use der::{Encode, Tag, Tagged};
use x509_cert::name::Name;

/// Every attribute in encoding order.
pub(super) fn attributes(name: &Name) -> Vec<(ObjectIdentifier, String)> {
    name.iter()
        .map(|attribute| (attribute.oid, string(&attribute.value)))
        .collect()
}

/// The text of a string value, `None` for another type.
pub(crate) fn text(value: &Any) -> Option<String> {
    let bytes = value.value();
    match value.tag() {
        Tag::Utf8String
        | Tag::PrintableString
        | Tag::Ia5String
        | Tag::NumericString
        | Tag::VisibleString => std::str::from_utf8(bytes).ok().map(str::to_owned),
        // T.61 in name only: issuers put Latin-1 in it.
        Tag::TeletexString => Some(bytes.iter().copied().map(char::from).collect()),
        Tag::BmpString if bytes.len().is_multiple_of(2) => String::from_utf16(
            &bytes
                .chunks_exact(2)
                .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
                .collect::<Vec<_>>(),
        )
        .ok(),
        _ => None,
    }
}

/// The text of a string value, or else `#` and the hex of its DER, as in RFC 4514.
pub(crate) fn string(value: &Any) -> String {
    text(value).unwrap_or_else(|| {
        let mut hex = "#".to_owned();
        for byte in value.to_der().unwrap_or_default() {
            let _ = write!(hex, "{byte:02x}");
        }
        hex
    })
}
