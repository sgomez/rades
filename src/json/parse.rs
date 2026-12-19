//! A strict RFC 8259 parser that keeps the span of every value.

use std::collections::HashSet;

use super::{JsonError, Kind, MAX_DEPTH, Member, Value};

/// The one value of `text`, between optional whitespace and nothing else.
pub(crate) fn parse(text: &[u8]) -> Result<Value, JsonError> {
    if text.starts_with(b"\xEF\xBB\xBF") {
        return Err(malformed(0, "byte order mark"));
    }
    if let Err(error) = std::str::from_utf8(text) {
        return Err(malformed(error.valid_up_to(), "invalid utf-8"));
    }
    let mut parser = Parser {
        text,
        at: 0,
        depth: 0,
    };
    parser.whitespace();
    let value = parser.value()?;
    parser.whitespace();
    if parser.at != text.len() {
        return Err(malformed(parser.at, "bytes after the value"));
    }
    Ok(value)
}

fn malformed(offset: usize, reason: &'static str) -> JsonError {
    JsonError::Malformed { offset, reason }
}

struct Parser<'a> {
    text: &'a [u8],
    at: usize,
    depth: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.text.get(self.at).copied()
    }

    fn whitespace(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.at += 1;
        }
    }

    fn expect(&mut self, byte: u8, reason: &'static str) -> Result<(), JsonError> {
        if self.peek() != Some(byte) {
            return Err(malformed(self.at, reason));
        }
        self.at += 1;
        Ok(())
    }

    fn value(&mut self) -> Result<Value, JsonError> {
        let start = self.at;
        let kind = match self.peek() {
            Some(b'{') => self.nested(Self::object)?,
            Some(b'[') => self.nested(Self::array)?,
            Some(b'"') => Kind::String(self.string()?),
            Some(b't') => self.literal(b"true", Kind::Bool(true))?,
            Some(b'f') => self.literal(b"false", Kind::Bool(false))?,
            Some(b'n') => self.literal(b"null", Kind::Null)?,
            Some(b'-' | b'0'..=b'9') => self.number()?,
            Some(_) => return Err(malformed(start, "expected a value")),
            None => return Err(malformed(start, "unexpected end")),
        };
        Ok(Value {
            span: start..self.at,
            kind,
        })
    }

    fn nested(
        &mut self,
        read: fn(&mut Self) -> Result<Kind, JsonError>,
    ) -> Result<Kind, JsonError> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err(JsonError::TooDeep { offset: self.at });
        }
        let kind = read(self);
        self.depth -= 1;
        kind
    }

    fn object(&mut self) -> Result<Kind, JsonError> {
        self.at += 1;
        self.whitespace();
        let mut members = Vec::new();
        if self.peek() == Some(b'}') {
            self.at += 1;
            return Ok(Kind::Object(members));
        }
        let mut names = HashSet::new();
        loop {
            self.whitespace();
            let offset = self.at;
            if self.peek() != Some(b'"') {
                return Err(malformed(offset, "expected a member name"));
            }
            let name = self.string()?;
            if !names.insert(name.clone()) {
                return Err(JsonError::DuplicateMember { offset, name });
            }
            self.whitespace();
            self.expect(b':', "expected a colon")?;
            self.whitespace();
            let value = self.value()?;
            members.push(Member { name, value });
            self.whitespace();
            match self.peek() {
                Some(b',') => self.at += 1,
                Some(b'}') => {
                    self.at += 1;
                    return Ok(Kind::Object(members));
                }
                _ => return Err(malformed(self.at, "expected a comma or a closing brace")),
            }
        }
    }

    fn array(&mut self) -> Result<Kind, JsonError> {
        self.at += 1;
        self.whitespace();
        let mut elements = Vec::new();
        if self.peek() == Some(b']') {
            self.at += 1;
            return Ok(Kind::Array(elements));
        }
        loop {
            self.whitespace();
            elements.push(self.value()?);
            self.whitespace();
            match self.peek() {
                Some(b',') => self.at += 1,
                Some(b']') => {
                    self.at += 1;
                    return Ok(Kind::Array(elements));
                }
                _ => return Err(malformed(self.at, "expected a comma or a closing bracket")),
            }
        }
    }

    fn literal(&mut self, word: &[u8], kind: Kind) -> Result<Kind, JsonError> {
        if !self.text[self.at..].starts_with(word) {
            return Err(malformed(self.at, "expected a value"));
        }
        self.at += word.len();
        Ok(kind)
    }

    fn digits(&mut self) -> usize {
        let start = self.at;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.at += 1;
        }
        self.at - start
    }

    fn number(&mut self) -> Result<Kind, JsonError> {
        if self.peek() == Some(b'-') {
            self.at += 1;
        }
        let start = self.at;
        match self.digits() {
            0 => return Err(malformed(self.at, "expected a digit")),
            n if n > 1 && self.text[start] == b'0' => {
                return Err(malformed(start, "leading zero"));
            }
            _ => {}
        }
        if self.peek() == Some(b'.') {
            self.at += 1;
            if self.digits() == 0 {
                return Err(malformed(self.at, "expected a digit"));
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.at += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.at += 1;
            }
            if self.digits() == 0 {
                return Err(malformed(self.at, "expected a digit"));
            }
        }
        Ok(Kind::Number)
    }

    fn string(&mut self) -> Result<String, JsonError> {
        self.at += 1;
        let mut out = String::new();
        loop {
            let run = self.at;
            while matches!(self.peek(), Some(b) if b != b'"' && b != b'\\' && b >= 0x20) {
                self.at += 1;
            }
            out.push_str(
                std::str::from_utf8(&self.text[run..self.at])
                    .map_err(|_| malformed(run, "invalid utf-8"))?,
            );
            match self.peek() {
                Some(b'"') => {
                    self.at += 1;
                    return Ok(out);
                }
                Some(b'\\') => out.push(self.escape()?),
                Some(_) => return Err(malformed(self.at, "control character in a string")),
                None => return Err(malformed(self.at, "unterminated string")),
            }
        }
    }

    fn escape(&mut self) -> Result<char, JsonError> {
        let offset = self.at;
        self.at += 1;
        let escaped = self.peek();
        self.at += 1;
        Ok(match escaped {
            Some(b'"') => '"',
            Some(b'\\') => '\\',
            Some(b'/') => '/',
            Some(b'b') => '\u{8}',
            Some(b'f') => '\u{c}',
            Some(b'n') => '\n',
            Some(b'r') => '\r',
            Some(b't') => '\t',
            Some(b'u') => {
                let unit = self.hex4()?;
                let code = match unit {
                    0xD800..=0xDBFF => {
                        if !self.text[self.at..].starts_with(b"\\u") {
                            return Err(malformed(offset, "lone surrogate"));
                        }
                        self.at += 2;
                        let low = self.hex4()?;
                        if !(0xDC00..=0xDFFF).contains(&low) {
                            return Err(malformed(offset, "lone surrogate"));
                        }
                        0x10000 + ((unit - 0xD800) << 10) + (low - 0xDC00)
                    }
                    0xDC00..=0xDFFF => return Err(malformed(offset, "lone surrogate")),
                    _ => unit,
                };
                char::from_u32(code).ok_or(malformed(offset, "invalid escape"))?
            }
            _ => return Err(malformed(offset, "invalid escape")),
        })
    }

    fn hex4(&mut self) -> Result<u32, JsonError> {
        let digits = self
            .text
            .get(self.at..self.at + 4)
            .and_then(|d| std::str::from_utf8(d).ok())
            .filter(|d| d.bytes().all(|b| b.is_ascii_hexdigit()))
            .ok_or(malformed(self.at, "invalid escape"))?;
        self.at += 4;
        u32::from_str_radix(digits, 16).map_err(|_| malformed(self.at, "invalid escape"))
    }
}
