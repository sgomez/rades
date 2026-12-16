//! Which bytes stand for which characters: UTF-8, ISO-8859-1, or ASCII under another name.

use super::XmlError;

/// The encoding a document is read and written in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Encoding {
    Utf8,
    Latin1,
    /// Another ASCII-compatible encoding, accepted only while every byte is ASCII.
    Ascii(String),
}

impl Encoding {
    pub(super) fn from_label(label: Option<&str>, bom: bool) -> Result<Self, XmlError> {
        let Some(label) = label else {
            return Ok(Self::Utf8);
        };
        let lower = label.to_ascii_lowercase();
        if bom && lower != "utf-8" {
            return Err(XmlError::Encoding(format!(
                "{label} after a utf-8 byte order mark"
            )));
        }
        Ok(match lower.as_str() {
            "utf-8" => Self::Utf8,
            "iso-8859-1" | "iso_8859-1" | "iso_8859-1:1987" | "latin1" | "l1" | "iso-ir-100"
            | "cp819" | "ibm819" | "csisolatin1" => Self::Latin1,
            _ if lower.starts_with("utf-16")
                || lower.starts_with("utf-32")
                || lower.starts_with("ucs-")
                || lower.starts_with("ebcdic")
                || lower.starts_with("ibm") =>
            {
                return Err(XmlError::Encoding(label.to_owned()));
            }
            _ => Self::Ascii(label.to_owned()),
        })
    }

    /// Fails on bytes the encoding does not define, or on characters XML forbids.
    pub(super) fn validate(&self, bytes: &[u8]) -> Result<(), XmlError> {
        let bad = |offset| XmlError::Malformed {
            offset,
            reason: "character not allowed in xml",
        };
        match self {
            Self::Utf8 => {
                let text = std::str::from_utf8(bytes).map_err(|e| {
                    XmlError::Encoding(format!("invalid utf-8 at {}", e.valid_up_to()))
                })?;
                match text.char_indices().find(|&(_, c)| !is_xml_char(c)) {
                    Some((offset, _)) => Err(bad(offset)),
                    None => Ok(()),
                }
            }
            Self::Latin1 => match bytes.iter().position(|&b| !is_xml_char(char::from(b))) {
                Some(offset) => Err(bad(offset)),
                None => Ok(()),
            },
            Self::Ascii(name) => {
                if let Some(offset) = bytes.iter().position(|b| !b.is_ascii()) {
                    return Err(XmlError::Encoding(format!(
                        "{name} with a non-ascii byte at {offset}"
                    )));
                }
                match bytes.iter().position(|&b| !is_xml_char(char::from(b))) {
                    Some(offset) => Err(bad(offset)),
                    None => Ok(()),
                }
            }
        }
    }

    /// The characters of bytes already validated.
    pub(super) fn decode(&self, bytes: &[u8]) -> String {
        match self {
            Self::Utf8 => String::from_utf8_lossy(bytes).into_owned(),
            Self::Latin1 | Self::Ascii(_) => bytes.iter().map(|&b| char::from(b)).collect(),
        }
    }

    /// Bytes for text written into the document; what the encoding lacks becomes a character
    /// reference, so it must only go in content or attribute values.
    pub(crate) fn encode(&self, text: &str) -> Vec<u8> {
        let limit = match self {
            Self::Utf8 => return text.as_bytes().to_vec(),
            Self::Latin1 => 0xFF,
            Self::Ascii(_) => 0x7F,
        };
        let mut out = Vec::with_capacity(text.len());
        for c in text.chars() {
            match u8::try_from(u32::from(c)) {
                Ok(b) if u32::from(b) <= limit => out.push(b),
                _ => out.extend_from_slice(format!("&#x{:X};", u32::from(c)).as_bytes()),
            }
        }
        out
    }
}

pub(super) fn is_xml_char(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r' | '\u{20}'..='\u{D7FF}' | '\u{E000}'..='\u{FFFD}' | '\u{10000}'..)
}
