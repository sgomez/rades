//! Insertion into a JSON text, which leaves every byte already there as it was (ADR-0007).

use std::fmt::Write as _;

use super::{Kind, Value};

/// `text` with `element`, JSON already written, as the last element of `array`.
pub(crate) fn insert_element(text: &[u8], array: &Value, element: &str) -> Option<Vec<u8>> {
    let Kind::Array(elements) = &array.kind else {
        return None;
    };
    Some(splice(
        text,
        array,
        elements.last().map(|e| e.span.end),
        element,
    ))
}

/// `text` with the member `name`, whose value is JSON already written, last in `object`.
pub(crate) fn insert_member(
    text: &[u8],
    object: &Value,
    name: &str,
    value: &str,
) -> Option<Vec<u8>> {
    let Kind::Object(members) = &object.kind else {
        return None;
    };
    let member = format!("{}:{value}", string(name));
    Some(splice(
        text,
        object,
        members.last().map(|m| m.value.span.end),
        &member,
    ))
}

/// `text` with `value` written instead of `old`: a component of `etsiU` rewritten around an
/// insertion into a nested countersignature.
pub(crate) fn replace(text: &[u8], old: &Value, value: &[u8]) -> Vec<u8> {
    [&text[..old.span.start], value, &text[old.span.end..]].concat()
}

fn splice(text: &[u8], container: &Value, after_last: Option<usize>, item: &str) -> Vec<u8> {
    let (at, item) = match after_last {
        Some(end) => (end, format!(",{item}")),
        None => (container.span.start + 1, item.to_owned()),
    };
    let mut out = Vec::with_capacity(text.len() + item.len());
    out.extend_from_slice(&text[..at]);
    out.extend_from_slice(item.as_bytes());
    out.extend_from_slice(&text[at..]);
    out
}

/// `text` as a JSON string, escaping only what RFC 8259 requires.
pub(crate) fn string(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if u32::from(c) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}
