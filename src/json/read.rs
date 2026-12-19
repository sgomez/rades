//! A strict RFC 8259 reader that keeps the byte span of every value.

use std::collections::HashSet;
use std::ops::Range;

use crate::Error;

/// How deep arrays and objects may nest before reading stops.
const MAX_DEPTH: usize = 64;

/// A JSON value and the bytes it was read from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Value {
    pub(crate) span: Range<usize>,
    pub(crate) kind: Kind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Kind {
    Null,
    Bool(bool),
    Number,
    String(String),
    Array(Vec<Value>),
    Object(Vec<(String, Value)>),
}

impl Value {
    pub(crate) fn as_str(&self) -> Option<&str> {
        match &self.kind {
            Kind::String(text) => Some(text),
            _ => None,
        }
    }

    pub(crate) fn as_array(&self) -> Option<&[Value]> {
        match &self.kind {
            Kind::Array(values) => Some(values),
            _ => None,
        }
    }

    pub(crate) fn as_object(&self) -> Option<&[(String, Value)]> {
        match &self.kind {
            Kind::Object(members) => Some(members),
            _ => None,
        }
    }

    /// Each member of an object read from `text` with its name and the text from that name to the
    /// end of its value, as found.
    pub(crate) fn member_texts<'a>(&'a self, text: &'a [u8]) -> Vec<(&'a str, &'a [u8])> {
        let mut at = self.span.start + 1;
        self.as_object()
            .unwrap_or_default()
            .iter()
            .map(|(name, value)| {
                while matches!(text[at], b' ' | b'\t' | b'\r' | b'\n' | b',') {
                    at += 1;
                }
                let member = &text[at..value.span.end];
                at = value.span.end;
                (name.as_str(), member)
            })
            .collect()
    }

    pub(crate) fn get(&self, name: &str) -> Option<&Value> {
        self.as_object()?
            .iter()
            .find(|(member, _)| member == name)
            .map(|(_, value)| value)
    }
}

/// The one value of `text`, with only whitespace around it.
pub(crate) fn parse(text: &[u8]) -> Result<Value, Error> {
    if text.starts_with(b"\xEF\xBB\xBF") {
        return Err(fail(0, "byte order mark"));
    }
    if let Err(error) = std::str::from_utf8(text) {
        return Err(fail(error.valid_up_to(), "invalid utf-8"));
    }
    let mut reader = Reader { text, at: 0 };
    reader.skip_whitespace();
    let value = reader.value(0)?;
    reader.skip_whitespace();
    if reader.at < text.len() {
        return Err(fail(reader.at, "bytes after the value"));
    }
    Ok(value)
}

fn fail(offset: usize, reason: &'static str) -> Error {
    Error::Json { offset, reason }
}

struct Reader<'a> {
    text: &'a [u8],
    at: usize,
}

impl Reader<'_> {
    fn peek(&self) -> Option<u8> {
        self.text.get(self.at).copied()
    }

    fn skip_whitespace(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.at += 1;
        }
    }

    fn expect(&mut self, byte: u8, reason: &'static str) -> Result<(), Error> {
        if self.peek() == Some(byte) {
            self.at += 1;
            Ok(())
        } else {
            Err(fail(self.at, reason))
        }
    }

    fn value(&mut self, depth: usize) -> Result<Value, Error> {
        let start = self.at;
        let kind = match self.peek() {
            Some(b'{') => self.object(depth + 1)?,
            Some(b'[') => self.array(depth + 1)?,
            Some(b'"') => Kind::String(self.string()?),
            Some(b't') => self.literal(b"true", Kind::Bool(true))?,
            Some(b'f') => self.literal(b"false", Kind::Bool(false))?,
            Some(b'n') => self.literal(b"null", Kind::Null)?,
            Some(b'-' | b'0'..=b'9') => self.number()?,
            _ => return Err(fail(start, "expected a value")),
        };
        Ok(Value {
            span: start..self.at,
            kind,
        })
    }

    fn literal(&mut self, word: &[u8], kind: Kind) -> Result<Kind, Error> {
        if self.text[self.at..].starts_with(word) {
            self.at += word.len();
            Ok(kind)
        } else {
            Err(fail(self.at, "expected a value"))
        }
    }

    fn digits(&mut self) -> usize {
        let start = self.at;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.at += 1;
        }
        self.at - start
    }

    fn number(&mut self) -> Result<Kind, Error> {
        if self.peek() == Some(b'-') {
            self.at += 1;
        }
        match self.peek() {
            Some(b'0') => self.at += 1,
            Some(b'1'..=b'9') => {
                self.digits();
            }
            _ => return Err(fail(self.at, "expected a digit")),
        }
        if self.peek() == Some(b'.') {
            self.at += 1;
            if self.digits() == 0 {
                return Err(fail(self.at, "expected a digit"));
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.at += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.at += 1;
            }
            if self.digits() == 0 {
                return Err(fail(self.at, "expected a digit"));
            }
        }
        Ok(Kind::Number)
    }

    fn string(&mut self) -> Result<String, Error> {
        self.at += 1;
        let mut out = String::new();
        loop {
            let start = self.at;
            while !matches!(self.peek(), None | Some(b'"' | b'\\' | 0..=0x1F)) {
                self.at += 1;
            }
            // `parse` checked the whole text is UTF-8 and these bounds are ASCII bytes.
            out.push_str(std::str::from_utf8(&self.text[start..self.at]).unwrap_or_default());
            match self.peek() {
                Some(b'"') => {
                    self.at += 1;
                    return Ok(out);
                }
                Some(b'\\') => out.push(self.escape()?),
                Some(_) => return Err(fail(self.at, "control character in a string")),
                None => return Err(fail(self.at, "unterminated string")),
            }
        }
    }

    fn escape(&mut self) -> Result<char, Error> {
        let start = self.at;
        self.at += 1;
        let byte = self
            .peek()
            .ok_or_else(|| fail(self.at, "unterminated string"))?;
        self.at += 1;
        Ok(match byte {
            b'"' => '"',
            b'\\' => '\\',
            b'/' => '/',
            b'b' => '\u{8}',
            b'f' => '\u{c}',
            b'n' => '\n',
            b'r' => '\r',
            b't' => '\t',
            b'u' => {
                let high = self.hex4()?;
                let code = if (0xD800..0xDC00).contains(&high) {
                    if !self.text[self.at..].starts_with(b"\\u") {
                        return Err(fail(start, "lone surrogate"));
                    }
                    self.at += 2;
                    let low = self.hex4()?;
                    if !(0xDC00..0xE000).contains(&low) {
                        return Err(fail(start, "lone surrogate"));
                    }
                    0x10000 + ((high - 0xD800) << 10) + (low - 0xDC00)
                } else {
                    high
                };
                char::from_u32(code).ok_or_else(|| fail(start, "lone surrogate"))?
            }
            _ => return Err(fail(start, "invalid escape")),
        })
    }

    fn hex4(&mut self) -> Result<u32, Error> {
        let digits = self
            .text
            .get(self.at..self.at + 4)
            .and_then(|digits| std::str::from_utf8(digits).ok())
            .filter(|digits| digits.bytes().all(|b| b.is_ascii_hexdigit()))
            .ok_or_else(|| fail(self.at, "invalid escape"))?;
        self.at += 4;
        u32::from_str_radix(digits, 16).map_err(|_| fail(self.at, "invalid escape"))
    }

    fn array(&mut self, depth: usize) -> Result<Kind, Error> {
        if depth > MAX_DEPTH {
            return Err(fail(self.at, "nested too deep"));
        }
        self.at += 1;
        let mut values = Vec::new();
        self.skip_whitespace();
        if self.peek() == Some(b']') {
            self.at += 1;
            return Ok(Kind::Array(values));
        }
        loop {
            self.skip_whitespace();
            values.push(self.value(depth)?);
            self.skip_whitespace();
            match self.peek() {
                Some(b',') => self.at += 1,
                Some(b']') => {
                    self.at += 1;
                    return Ok(Kind::Array(values));
                }
                _ => return Err(fail(self.at, "expected `,` or `]`")),
            }
        }
    }

    fn object(&mut self, depth: usize) -> Result<Kind, Error> {
        if depth > MAX_DEPTH {
            return Err(fail(self.at, "nested too deep"));
        }
        self.at += 1;
        let mut members: Vec<(String, Value)> = Vec::new();
        let mut names = HashSet::new();
        self.skip_whitespace();
        if self.peek() == Some(b'}') {
            self.at += 1;
            return Ok(Kind::Object(members));
        }
        loop {
            self.skip_whitespace();
            let start = self.at;
            if self.peek() != Some(b'"') {
                return Err(fail(start, "expected a member name"));
            }
            let name = self.string()?;
            if !names.insert(name.clone()) {
                return Err(fail(start, "duplicate member"));
            }
            self.skip_whitespace();
            self.expect(b':', "expected `:`")?;
            self.skip_whitespace();
            let value = self.value(depth)?;
            members.push((name, value));
            self.skip_whitespace();
            match self.peek() {
                Some(b',') => self.at += 1,
                Some(b'}') => {
                    self.at += 1;
                    return Ok(Kind::Object(members));
                }
                _ => return Err(fail(self.at, "expected `,` or `}`")),
            }
        }
    }
}
