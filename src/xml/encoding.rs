//! Which bytes stand for which characters (XML 1.0 §4.3.3 and Appendix F).

mod tables;

use super::XmlError;

/// The encoding a document is read in, and what rades writes into it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Encoding {
    Utf8,
    Utf16Be,
    Utf16Le,
    UsAscii,
    Latin1,
    Latin2,
    Latin9,
    Windows1252,
}

/// What the first bytes of a file say before any declaration is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Start {
    Utf8Mark,
    Utf16BeMark,
    Utf16LeMark,
    /// No byte order mark: an encoding where ASCII characters are single bytes.
    Bytes,
}

impl Start {
    pub(super) fn sniff(bytes: &[u8]) -> Result<Self, XmlError> {
        let utf32: [&[u8]; 4] = [
            &[0, 0, 0xFE, 0xFF],
            &[0xFF, 0xFE, 0, 0],
            &[0, 0, 0, b'<'],
            &[b'<', 0, 0, 0],
        ];
        if utf32.iter().any(|p| bytes.starts_with(p)) {
            return Err(XmlError::UnsupportedEncoding("UTF-32".to_owned()));
        }
        if bytes.starts_with(&[0x4C, 0x6F, 0xA7, 0x94]) {
            return Err(XmlError::UnsupportedEncoding("EBCDIC".to_owned()));
        }
        Ok(if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
            Self::Utf8Mark
        } else if bytes.starts_with(&[0xFE, 0xFF]) {
            Self::Utf16BeMark
        } else if bytes.starts_with(&[0xFF, 0xFE]) {
            Self::Utf16LeMark
        } else if bytes.starts_with(&[0, b'<']) || bytes.starts_with(&[b'<', 0]) {
            return Err(XmlError::Malformed {
                offset: 0,
                reason: "utf-16 without a byte order mark",
            });
        } else {
            Self::Bytes
        })
    }

    pub(super) fn mark_len(self) -> usize {
        match self {
            Self::Utf8Mark => 3,
            Self::Utf16BeMark | Self::Utf16LeMark => 2,
            Self::Bytes => 0,
        }
    }

    /// The encoding the declaration names, which must agree with the start of the file.
    pub(super) fn encoding(self, declared: Option<&str>) -> Result<Encoding, XmlError> {
        let Some(declared) = declared else {
            return Ok(match self {
                Self::Utf16BeMark => Encoding::Utf16Be,
                Self::Utf16LeMark => Encoding::Utf16Le,
                Self::Utf8Mark | Self::Bytes => Encoding::Utf8,
            });
        };
        let label = declared.to_ascii_lowercase();
        let encoding =
            named(&label).ok_or_else(|| XmlError::UnsupportedEncoding(declared.to_owned()))?;
        let (agrees, found) = match self {
            Self::Utf8Mark => (encoding == Encoding::Utf8, "a utf-8 byte order mark"),
            Self::Utf16BeMark => (
                label == "utf-16" || encoding == Encoding::Utf16Be,
                "a utf-16 big-endian byte order mark",
            ),
            Self::Utf16LeMark => (
                label == "utf-16" || encoding == Encoding::Utf16Le,
                "a utf-16 little-endian byte order mark",
            ),
            Self::Bytes => (
                !matches!(encoding, Encoding::Utf16Be | Encoding::Utf16Le),
                "no utf-16 byte order mark",
            ),
        };
        if !agrees {
            return Err(XmlError::EncodingMismatch {
                declared: declared.to_owned(),
                found,
            });
        }
        Ok(match self {
            Self::Utf16BeMark => Encoding::Utf16Be,
            Self::Utf16LeMark => Encoding::Utf16Le,
            Self::Utf8Mark | Self::Bytes => encoding,
        })
    }
}

/// The encoding an IANA label names, of those rades reads.
fn named(label: &str) -> Option<Encoding> {
    Some(match label {
        "utf-8" => Encoding::Utf8,
        "utf-16" | "utf-16be" => Encoding::Utf16Be,
        "utf-16le" => Encoding::Utf16Le,
        "us-ascii" | "ascii" | "ansi_x3.4-1968" | "iso646-us" | "csascii" => Encoding::UsAscii,
        "iso-8859-1" | "iso_8859-1" | "iso_8859-1:1987" | "latin1" | "l1" | "iso-ir-100"
        | "cp819" | "ibm819" | "csisolatin1" => Encoding::Latin1,
        "iso-8859-2" | "iso_8859-2" | "latin2" | "l2" | "iso-ir-101" | "csisolatin2" => {
            Encoding::Latin2
        }
        "iso-8859-15" | "iso_8859-15" | "latin-9" | "csiso885915" => Encoding::Latin9,
        "windows-1252" | "cswindows1252" => Encoding::Windows1252,
        _ => return None,
    })
}

impl Encoding {
    /// The characters of the bytes after the byte order mark, `mark` bytes long.
    pub(super) fn decode(self, bytes: &[u8], mark: usize) -> Result<String, XmlError> {
        let body = &bytes[mark..];
        let malformed = |offset: usize, reason| XmlError::Malformed {
            offset: mark + offset,
            reason,
        };
        let text = match self {
            Self::Utf8 => std::str::from_utf8(body)
                .map_err(|e| malformed(e.valid_up_to(), "invalid utf-8"))?
                .to_owned(),
            Self::UsAscii | Self::Latin1 | Self::Latin2 | Self::Latin9 | Self::Windows1252 => {
                let undefined = if self == Self::UsAscii {
                    "byte outside us-ascii"
                } else {
                    "byte with no character in windows-1252"
                };
                body.iter()
                    .enumerate()
                    .map(|(offset, &b)| {
                        self.character(b)
                            .ok_or_else(|| malformed(offset, undefined))
                    })
                    .collect::<Result<_, _>>()?
            }
            Self::Utf16Be | Self::Utf16Le => {
                if body.len() % 2 == 1 {
                    return Err(malformed(body.len() - 1, "odd number of bytes in utf-16"));
                }
                let units = body.chunks_exact(2).map(|pair| {
                    let pair = [pair[0], pair[1]];
                    if self == Self::Utf16Be {
                        u16::from_be_bytes(pair)
                    } else {
                        u16::from_le_bytes(pair)
                    }
                });
                let mut text = String::with_capacity(body.len() / 2);
                let mut offset = 0;
                for c in char::decode_utf16(units) {
                    let c = c.map_err(|_| malformed(offset, "unpaired utf-16 surrogate"))?;
                    offset += 2 * c.len_utf16();
                    text.push(c);
                }
                text
            }
        };
        match text.char_indices().find(|&(_, c)| !is_xml_char(c)) {
            Some((at, _)) => Err(XmlError::Malformed {
                offset: self.offset(&text[..at], mark),
                reason: "character not allowed in xml",
            }),
            None => Ok(text),
        }
    }

    /// The byte of the file where the characters `before` end.
    pub(super) fn offset(self, before: &str, mark: usize) -> usize {
        mark + match self {
            Self::Utf8 => before.len(),
            Self::UsAscii | Self::Latin1 | Self::Latin2 | Self::Latin9 | Self::Windows1252 => {
                before.chars().count()
            }
            Self::Utf16Be | Self::Utf16Le => 2 * before.encode_utf16().count(),
        }
    }
}

impl Encoding {
    /// Bytes 0x80 to 0xFF, of the encodings that need a table for them.
    fn table(self) -> Option<&'static [char; 128]> {
        match self {
            Self::Latin2 => Some(&tables::LATIN_2),
            Self::Latin9 => Some(&tables::LATIN_9),
            Self::Windows1252 => Some(&tables::WINDOWS_1252),
            _ => None,
        }
    }

    /// The character of a byte, in an encoding of one byte for each.
    fn character(self, byte: u8) -> Option<char> {
        match self.table() {
            _ if byte.is_ascii() => Some(char::from(byte)),
            Some(table) => Some(table[usize::from(byte - 0x80)]).filter(|&c| c != '\0'),
            None => (self == Self::Latin1).then(|| char::from(byte)),
        }
    }

    /// The byte of a character, in an encoding of one byte for each.
    fn byte(self, c: char) -> Option<u8> {
        match self.table() {
            _ if c.is_ascii() => u8::try_from(c).ok(),
            Some(table) => (0x80..=0xFF)
                .zip(table)
                .find(|&(_, &t)| t == c)
                .map(|p| p.0),
            None => u8::try_from(c).ok().filter(|_| self == Self::Latin1),
        }
    }
}

pub(super) fn is_xml_char(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r' | '\u{20}'..='\u{D7FF}' | '\u{E000}'..='\u{FFFD}' | '\u{10000}'..)
}

impl Encoding {
    /// `text` in this encoding; a character it cannot hold becomes a character reference, so
    /// `text` must hold such characters only in character data and attribute values.
    pub(crate) fn encode(self, text: &str) -> Vec<u8> {
        match self {
            Self::Utf8 => text.as_bytes().to_vec(),
            Self::Utf16Be => text.encode_utf16().flat_map(u16::to_be_bytes).collect(),
            Self::Utf16Le => text.encode_utf16().flat_map(u16::to_le_bytes).collect(),
            Self::UsAscii | Self::Latin1 | Self::Latin2 | Self::Latin9 | Self::Windows1252 => {
                let mut out = Vec::with_capacity(text.len());
                for c in text.chars() {
                    match self.byte(c) {
                        Some(byte) => out.push(byte),
                        None => out.extend(format!("&#x{:X};", u32::from(c)).bytes()),
                    }
                }
                out
            }
        }
    }
}
