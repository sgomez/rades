//! PDF objects (ISO 32000-1, section 7.3) and how they are written.

use super::PdfError;

/// An object number and its generation.
pub(crate) type Id = (u32, u16);

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Object {
    Null,
    Bool(bool),
    Int(i64),
    /// Kept as written.
    Real(Vec<u8>),
    Str {
        raw: Vec<u8>,
        bytes: Vec<u8>,
    },
    Name(Vec<u8>),
    Array(Vec<Object>),
    Dict(Dict),
    Ref(Id),
}

impl Object {
    pub(crate) fn name(name: &str) -> Self {
        Self::Name(name.as_bytes().to_vec())
    }

    /// A text string: ASCII as it is, anything else in UTF-16BE.
    pub(crate) fn text(text: &str) -> Self {
        let bytes = if text.is_ascii() {
            text.as_bytes().to_vec()
        } else {
            let units = text.encode_utf16().flat_map(u16::to_be_bytes);
            [0xfe, 0xff].into_iter().chain(units).collect()
        };
        let mut raw = vec![b'<'];
        raw.extend(hex(&bytes));
        raw.push(b'>');
        Self::Str { raw, bytes }
    }

    pub(crate) fn as_int(&self) -> Option<i64> {
        match self {
            Self::Int(n) => Some(*n),
            _ => None,
        }
    }

    pub(crate) fn as_name(&self) -> Option<&[u8]> {
        match self {
            Self::Name(name) => Some(name),
            _ => None,
        }
    }

    pub(crate) fn as_dict(&self) -> Option<&Dict> {
        match self {
            Self::Dict(dict) => Some(dict),
            _ => None,
        }
    }

    pub(crate) fn as_array(&self) -> Option<&[Object]> {
        match self {
            Self::Array(items) => Some(items),
            _ => None,
        }
    }

    pub(crate) fn as_ref(&self) -> Option<Id> {
        match self {
            Self::Ref(id) => Some(*id),
            _ => None,
        }
    }

    /// A text string decoded; `PDFDocEncoding` is read as Latin-1.
    pub(crate) fn as_text(&self) -> Option<String> {
        let Self::Str { bytes, .. } = self else {
            return None;
        };
        Some(if let Some(utf16) = bytes.strip_prefix(&[0xfe, 0xff]) {
            let units: Vec<u16> = utf16
                .chunks(2)
                .map(|c| u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]))
                .collect();
            String::from_utf16_lossy(&units)
        } else {
            bytes.iter().map(|b| char::from(*b)).collect()
        })
    }

    pub(crate) fn write(&self, out: &mut Vec<u8>) {
        match self {
            Self::Null => out.extend(b"null"),
            Self::Bool(b) => out.extend(b.to_string().bytes()),
            Self::Int(n) => out.extend(n.to_string().bytes()),
            Self::Real(raw) | Self::Str { raw, .. } => out.extend(raw),
            Self::Name(name) => write_name(name, out),
            Self::Array(items) => {
                out.push(b'[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(b' ');
                    }
                    item.write(out);
                }
                out.push(b']');
            }
            Self::Dict(dict) => dict.write(out),
            Self::Ref((number, generation)) => {
                out.extend(format!("{number} {generation} R").bytes());
            }
        }
    }
}

/// A dictionary in the order it was written.
#[derive(Debug, Clone, PartialEq, Default)]
pub(crate) struct Dict(pub(crate) Vec<(Vec<u8>, Object)>);

impl Dict {
    /// The value of `key`, a null one as absent.
    pub(crate) fn get(&self, key: &str) -> Option<&Object> {
        self.0
            .iter()
            .find(|(k, _)| k == key.as_bytes())
            .map(|(_, v)| v)
            .filter(|v| **v != Object::Null)
    }

    pub(crate) fn set(&mut self, key: &str, value: Object) {
        self.remove(key);
        self.0.push((key.as_bytes().to_vec(), value));
    }

    pub(crate) fn with(mut self, key: &str, value: Object) -> Self {
        self.set(key, value);
        self
    }

    pub(crate) fn remove(&mut self, key: &str) {
        self.0.retain(|(k, _)| k != key.as_bytes());
    }

    fn write(&self, out: &mut Vec<u8>) {
        out.extend(b"<<");
        for (key, value) in &self.0 {
            write_name(key, out);
            out.push(b' ');
            value.write(out);
        }
        out.extend(b">>");
    }
}

pub(crate) fn hex(bytes: &[u8]) -> impl Iterator<Item = u8> {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    bytes
        .iter()
        .flat_map(|b| [DIGITS[usize::from(b >> 4)], DIGITS[usize::from(b & 15)]])
}

fn write_name(name: &[u8], out: &mut Vec<u8>) {
    out.push(b'/');
    for &b in name {
        if b.is_ascii_graphic() && !b"()<>[]{}/%#".contains(&b) {
            out.push(b);
        } else {
            out.push(b'#');
            out.extend(hex(&[b]));
        }
    }
}

pub(crate) fn is_space(b: u8) -> bool {
    matches!(b, 0 | 9 | 10 | 12 | 13 | 32)
}

fn is_delimiter(b: u8) -> bool {
    b"()<>[]{}/%".contains(&b)
}

const MAX_NESTING: usize = 64;

pub(crate) struct Parser<'a> {
    pub(crate) buf: &'a [u8],
    pub(crate) pos: usize,
}

impl<'a> Parser<'a> {
    pub(crate) fn new(buf: &'a [u8], pos: usize) -> Self {
        Self { buf, pos }
    }

    fn fail(&self, what: &str) -> PdfError {
        PdfError::Syntax {
            offset: self.pos,
            expected: what.to_owned(),
        }
    }

    fn rest(&self) -> &'a [u8] {
        self.buf.get(self.pos..).unwrap_or_default()
    }

    pub(crate) fn skip_space(&mut self) {
        while let Some(&b) = self.buf.get(self.pos) {
            if b == b'%' {
                while !matches!(self.buf.get(self.pos), None | Some(b'\r' | b'\n')) {
                    self.pos += 1;
                }
            } else if is_space(b) {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    pub(crate) fn eat(&mut self, token: &[u8]) -> bool {
        let found = self.rest().starts_with(token);
        if found {
            self.pos += token.len();
        }
        found
    }

    pub(crate) fn keyword(&mut self, word: &str) -> Result<(), PdfError> {
        self.skip_space();
        if self.eat(word.as_bytes()) {
            Ok(())
        } else {
            Err(self.fail(word))
        }
    }

    pub(crate) fn unsigned(&mut self) -> Result<u64, PdfError> {
        self.skip_space();
        let digits = self
            .rest()
            .iter()
            .take_while(|b| b.is_ascii_digit())
            .count();
        let n = std::str::from_utf8(&self.rest()[..digits])
            .ok()
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| self.fail("a number"))?;
        self.pos += digits;
        Ok(n)
    }

    /// `n g obj`.
    pub(crate) fn header(&mut self) -> Result<Id, PdfError> {
        let number = self.unsigned()?;
        let generation = self.unsigned()?;
        self.keyword("obj")?;
        match (u32::try_from(number), u16::try_from(generation)) {
            (Ok(number), Ok(generation)) => Ok((number, generation)),
            _ => Err(self.fail("an object number")),
        }
    }

    pub(crate) fn object(&mut self) -> Result<Object, PdfError> {
        self.nested(0)
    }

    fn nested(&mut self, depth: usize) -> Result<Object, PdfError> {
        if depth > MAX_NESTING {
            return Err(PdfError::Limit("object nesting"));
        }
        self.skip_space();
        let Some(&first) = self.buf.get(self.pos) else {
            return Err(self.fail("an object"));
        };
        match first {
            b'/' => Ok(Object::Name(self.name())),
            b'(' => self.literal(),
            b'[' => {
                self.pos += 1;
                let mut items = Vec::new();
                loop {
                    self.skip_space();
                    if self.eat(b"]") {
                        return Ok(Object::Array(items));
                    }
                    items.push(self.nested(depth + 1)?);
                }
            }
            b'<' if self.rest().starts_with(b"<<") => {
                self.pos += 2;
                let mut dict = Dict::default();
                loop {
                    self.skip_space();
                    if self.eat(b">>") {
                        return Ok(Object::Dict(dict));
                    }
                    if self.buf.get(self.pos) != Some(&b'/') {
                        return Err(self.fail("a dictionary key"));
                    }
                    let key = self.name();
                    dict.0.push((key, self.nested(depth + 1)?));
                }
            }
            b'<' => self.hex_string(),
            b'+' | b'-' | b'.' | b'0'..=b'9' => Ok(self.number()),
            _ => {
                for (word, value) in [
                    ("null", Object::Null),
                    ("true", Object::Bool(true)),
                    ("false", Object::Bool(false)),
                ] {
                    if self.eat(word.as_bytes()) {
                        return Ok(value);
                    }
                }
                Err(self.fail("an object"))
            }
        }
    }

    fn token(&mut self) -> &'a [u8] {
        let rest = self.rest();
        let len = rest
            .iter()
            .take_while(|b| !is_space(**b) && !is_delimiter(**b))
            .count();
        self.pos += len;
        &rest[..len]
    }

    fn name(&mut self) -> Vec<u8> {
        self.pos += 1;
        let raw = self.token();
        let mut name = Vec::with_capacity(raw.len());
        let mut i = 0;
        while i < raw.len() {
            let escaped = (raw[i] == b'#')
                .then(|| raw.get(i + 1..i + 3))
                .flatten()
                .and_then(|h| Some(nibble(h[0])? << 4 | nibble(h[1])?));
            name.push(escaped.unwrap_or(raw[i]));
            i += if escaped.is_some() { 3 } else { 1 };
        }
        name
    }

    /// A number, or a reference if it starts one.
    fn number(&mut self) -> Object {
        let token = self.token();
        let Some(n) = std::str::from_utf8(token).ok().and_then(|s| s.parse().ok()) else {
            return Object::Real(token.to_vec());
        };
        let after = self.pos;
        if let Ok(number) = u32::try_from(n) {
            if let Ok(generation) = self.unsigned() {
                self.skip_space();
                if let (b"R", Ok(generation)) = (self.token(), u16::try_from(generation)) {
                    return Object::Ref((number, generation));
                }
            }
        }
        self.pos = after;
        Object::Int(n)
    }

    fn hex_string(&mut self) -> Result<Object, PdfError> {
        let start = self.pos;
        let len = self
            .rest()
            .iter()
            .position(|b| *b == b'>')
            .ok_or_else(|| self.fail("the end of a string"))?;
        self.pos += len + 1;
        let mut digits = Vec::with_capacity(len);
        for &b in &self.buf[start + 1..start + len] {
            match nibble(b) {
                Some(digit) => digits.push(digit),
                None if is_space(b) => {}
                None => return Err(self.fail("a hexadecimal string")),
            }
        }
        let bytes = digits
            .chunks(2)
            .map(|c| c[0] << 4 | c.get(1).unwrap_or(&0))
            .collect();
        Ok(Object::Str {
            raw: self.buf[start..self.pos].to_vec(),
            bytes,
        })
    }

    fn literal(&mut self) -> Result<Object, PdfError> {
        let start = self.pos;
        self.pos += 1;
        let mut open = 1;
        let mut bytes = Vec::new();
        while open > 0 {
            let Some(&b) = self.buf.get(self.pos) else {
                return Err(self.fail("the end of a string"));
            };
            self.pos += 1;
            match b {
                b'\\' => self.escape(&mut bytes),
                b'(' => {
                    open += 1;
                    bytes.push(b);
                }
                b')' => {
                    open -= 1;
                    if open > 0 {
                        bytes.push(b);
                    }
                }
                _ => bytes.push(b),
            }
        }
        Ok(Object::Str {
            raw: self.buf[start..self.pos].to_vec(),
            bytes,
        })
    }

    fn escape(&mut self, bytes: &mut Vec<u8>) {
        let Some(&b) = self.buf.get(self.pos) else {
            return;
        };
        self.pos += 1;
        match b {
            b'n' => bytes.push(b'\n'),
            b'r' => bytes.push(b'\r'),
            b't' => bytes.push(b'\t'),
            b'b' => bytes.push(8),
            b'f' => bytes.push(12),
            b'\n' => {}
            b'\r' => {
                self.eat(b"\n");
            }
            b'0'..=b'7' => {
                let mut value = u32::from(b - b'0');
                for _ in 0..2 {
                    match self.buf.get(self.pos) {
                        Some(&d @ b'0'..=b'7') => {
                            value = value * 8 + u32::from(d - b'0');
                            self.pos += 1;
                        }
                        _ => break,
                    }
                }
                bytes.push((value & 0xff) as u8);
            }
            _ => bytes.push(b),
        }
    }
}

fn nibble(b: u8) -> Option<u8> {
    char::from(b)
        .to_digit(16)
        .and_then(|d| u8::try_from(d).ok())
}
