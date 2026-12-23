//! The V1 `IssuerSerial`, whose name signers write in different ways (RFC 4514, RFC 1779).

use der::Decode;
use der::asn1::{Any, ObjectIdentifier};

use crate::Certificate;
use crate::certificate::attribute_text;

const KEYWORDS: [(&[&str], &str); 21] = [
    (&["CN"], "2.5.4.3"),
    (&["SN", "SURNAME"], "2.5.4.4"),
    (&["SERIALNUMBER"], "2.5.4.5"),
    (&["C"], "2.5.4.6"),
    (&["L"], "2.5.4.7"),
    (&["ST", "S"], "2.5.4.8"),
    (&["STREET"], "2.5.4.9"),
    (&["O"], "2.5.4.10"),
    (&["OU"], "2.5.4.11"),
    (&["T", "TITLE"], "2.5.4.12"),
    (&["DESCRIPTION"], "2.5.4.13"),
    (&["POSTALCODE"], "2.5.4.17"),
    (&["G", "GN", "GIVENNAME"], "2.5.4.42"),
    (&["INITIALS"], "2.5.4.43"),
    (&["DNQ", "DNQUALIFIER"], "2.5.4.46"),
    (&["PSEUDONYM"], "2.5.4.65"),
    (&["ORGANIZATIONIDENTIFIER"], "2.5.4.97"),
    (&["DC"], "0.9.2342.19200300.100.1.25"),
    (&["UID"], "0.9.2342.19200300.100.1.1"),
    (&["E", "EMAIL", "EMAILADDRESS"], "1.2.840.113549.1.9.1"),
    (&["UNSTRUCTUREDNAME"], "1.2.840.113549.1.9.2"),
];

/// Whether `text` has the attributes of the certificate's issuer, in any order.
pub(super) fn is_issuer(text: &str, certificate: &Certificate) -> bool {
    let Some(mut named) = attributes(text) else {
        return false;
    };
    let mut issuer = certificate.issuer_attributes();
    named.sort();
    issuer.sort();
    named == issuer
}

/// Whether the decimal `text` is the serial number of the certificate.
pub(super) fn is_serial(text: &str, certificate: &Certificate) -> bool {
    let serial = certificate.serial_number();
    let significant = |bytes: &[u8]| bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    let serial = &serial[significant(serial)..];
    if text.is_empty() {
        return false;
    }
    let text = text.trim_start_matches('0');
    // A decimal longer than this cannot be the number, and would take quadratic time to read.
    if text.len() > serial.len() * 3 {
        return false;
    }
    let mut number: Vec<u8> = Vec::new();
    for digit in text.chars() {
        let Some(mut carry) = digit.to_digit(10) else {
            return false;
        };
        for byte in number.iter_mut().rev() {
            carry += u32::from(*byte) * 10;
            *byte = carry.to_le_bytes()[0];
            carry >>= 8;
        }
        if carry > 0 {
            number.insert(0, carry.to_le_bytes()[0]);
        }
    }
    number == serial
}

/// The attributes `text` writes; `None` if it is not a distinguished name.
fn attributes(text: &str) -> Option<Vec<(ObjectIdentifier, String)>> {
    let mut rest = text;
    let mut attributes = Vec::new();
    loop {
        let (key, after) = rest.split_once('=')?;
        let after = after.trim_start();
        let (value, next) = if let Some(quoted) = after.strip_prefix('"') {
            let (value, next) = value(quoted, &['"'])?;
            (value, next.strip_prefix('"')?.trim_start())
        } else if let Some(hex) = after.strip_prefix('#') {
            let end = hex.find([',', ';', '+']).unwrap_or(hex.len());
            let der = bytes(hex[..end].trim_end())?;
            (attribute_text(&Any::from_der(&der).ok()?), &hex[end..])
        } else {
            value(after, &[',', ';', '+'])?
        };
        attributes.push((identifier(key.trim())?, value));
        if next.is_empty() {
            return Some(attributes);
        }
        rest = next.strip_prefix([',', ';', '+'])?;
    }
}

fn identifier(key: &str) -> Option<ObjectIdentifier> {
    let keyword = KEYWORDS
        .iter()
        .find(|(names, _)| names.iter().any(|name| name.eq_ignore_ascii_case(key)));
    let oid = match keyword {
        Some((_, oid)) => oid,
        None => key
            .strip_prefix("OID.")
            .or_else(|| key.strip_prefix("oid."))
            .unwrap_or(key),
    };
    ObjectIdentifier::new(oid).ok()
}

/// The value up to the first unescaped `end`, without its unescaped trailing spaces, and what
/// follows.
fn value<'a>(text: &'a str, end: &[char]) -> Option<(String, &'a str)> {
    let mut value = Vec::new();
    let mut kept = 0;
    let mut chars = text.char_indices();
    let mut rest = "";
    while let Some((at, c)) = chars.next() {
        if end.contains(&c) {
            rest = &text[at..];
            break;
        }
        if c == '\\' {
            let pair = text.get(at + 1..at + 3).and_then(bytes);
            if let Some(byte) = pair {
                value.extend(byte);
                chars.nth(1);
            } else {
                let (_, escaped) = chars.next()?;
                value.extend(escaped.encode_utf8(&mut [0; 4]).as_bytes());
            }
            kept = value.len();
        } else {
            value.extend(c.encode_utf8(&mut [0; 4]).as_bytes());
            if c != ' ' || end.contains(&'"') {
                kept = value.len();
            }
        }
    }
    value.truncate(kept);
    Some((String::from_utf8(value).ok()?, rest))
}

fn bytes(hex: &str) -> Option<Vec<u8>> {
    if !hex.len().is_multiple_of(2) || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..hex.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).ok())
        .collect()
}
