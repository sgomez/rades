//! Reading PDF syntax from bytes (ISO 32000-1, sections 7.2 and 7.3).

use super::object::{Dict, Id, Object};
use super::{MAX_NESTING, PdfError};

pub(super) fn is_blank(b: u8) -> bool {
    matches!(b, 0 | 9 | 10 | 12 | 13 | 32)
}

fn is_delimiter(b: u8) -> bool {
    b"()<>[]{}/%".contains(&b)
}

pub(super) fn is_regular(b: u8) -> bool {
    !is_blank(b) && !is_delimiter(b)
}

pub(super) struct Parser<'a> {
    bytes: &'a [u8],
    pub(super) pos: usize,
    /// The furthest position it went back from.
    furthest: usize,
}

impl<'a> Parser<'a> {
    pub(super) fn new(bytes: &'a [u8], pos: usize) -> Self {
        Self {
            bytes,
            pos,
            furthest: pos,
        }
    }

    /// How many bytes it has read from `start`, with those it went back from.
    pub(super) fn scanned(&self, start: usize) -> usize {
        self.pos.max(self.furthest) - start
    }

    fn rest(&self) -> &'a [u8] {
        self.bytes.get(self.pos..).unwrap_or_default()
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    pub(super) fn expected(&self, expected: &'static str) -> PdfError {
        PdfError::Syntax {
            offset: self.pos,
            expected,
        }
    }

    fn take_while(&mut self, wanted: impl Fn(u8) -> bool) -> &'a [u8] {
        let rest = self.rest();
        let len = rest.iter().take_while(|b| wanted(**b)).count();
        self.pos += len;
        &rest[..len]
    }

    pub(super) fn skip_blanks(&mut self) {
        self.take_while(is_blank);
    }

    pub(super) fn skip_blanks_and_comments(&mut self) {
        self.skip_blanks();
        while self.peek() == Some(b'%') {
            self.take_while(|b| !matches!(b, b'\r' | b'\n'));
            self.skip_blanks();
        }
    }

    pub(super) fn eat(&mut self, text: &str) -> bool {
        let found = self.rest().starts_with(text.as_bytes());
        if found {
            self.pos += text.len();
        }
        found
    }

    /// The next `length` bytes, or `None` if there are fewer.
    pub(super) fn take(&mut self, length: usize) -> Option<&'a [u8]> {
        let taken = self.rest().get(..length)?;
        self.pos += length;
        Some(taken)
    }

    pub(super) fn keyword(&mut self, word: &'static str) -> Result<(), PdfError> {
        if self.eat(word) {
            Ok(())
        } else {
            Err(self.expected(word))
        }
    }

    pub(super) fn unsigned(&mut self) -> Result<u64, PdfError> {
        let start = self.pos;
        let digits = self.take_while(|b| b.is_ascii_digit());
        let number = std::str::from_utf8(digits)
            .ok()
            .and_then(|d| d.parse().ok());
        number.ok_or(PdfError::Syntax {
            offset: start,
            expected: "a number",
        })
    }

    /// The `n g obj` that starts an indirect object.
    pub(super) fn header(&mut self) -> Result<Id, PdfError> {
        let start = self.expected("an object");
        let number = self.unsigned()?;
        self.skip_blanks_and_comments();
        let generation = self.unsigned()?;
        self.skip_blanks_and_comments();
        self.keyword("obj")?;
        match (u32::try_from(number), u16::try_from(generation)) {
            (Ok(number), Ok(generation)) => Ok((number, generation)),
            _ => Err(start),
        }
    }

    pub(super) fn object(&mut self) -> Result<Object, PdfError> {
        self.nested(0)
    }

    fn nested(&mut self, depth: usize) -> Result<Object, PdfError> {
        self.skip_blanks_and_comments();
        match self.peek() {
            Some(b'/') => self.name().map(Object::Name),
            Some(b'(') => self.literal_string(),
            Some(b'[') => self.array(deeper(depth)?),
            Some(b'<') if self.rest().starts_with(b"<<") => self.dict(deeper(depth)?),
            Some(b'<') => self.hex_string(),
            Some(b'+' | b'-' | b'.' | b'0'..=b'9') => self.number(),
            _ => self.word(),
        }
    }

    fn array(&mut self, depth: usize) -> Result<Object, PdfError> {
        self.pos += 1;
        let mut items = Vec::new();
        loop {
            self.skip_blanks_and_comments();
            if self.eat("]") {
                return Ok(Object::Array(items));
            }
            items.push(self.nested(depth)?);
        }
    }

    fn dict(&mut self, depth: usize) -> Result<Object, PdfError> {
        self.pos += 2;
        let mut entries = Vec::new();
        loop {
            self.skip_blanks_and_comments();
            if self.eat(">>") {
                break;
            }
            if self.peek() != Some(b'/') {
                return Err(self.expected("a dictionary key"));
            }
            let key = self.name()?;
            entries.push((key, self.nested(depth)?));
        }
        Ok(Object::Dict(Dict::new(entries)))
    }

    fn regular(&mut self) -> &'a [u8] {
        self.take_while(is_regular)
    }

    fn word(&mut self) -> Result<Object, PdfError> {
        let error = self.expected("an object");
        match self.regular() {
            b"null" => Ok(Object::Null),
            b"true" => Ok(Object::Bool(true)),
            b"false" => Ok(Object::Bool(false)),
            _ => Err(error),
        }
    }

    fn name(&mut self) -> Result<Vec<u8>, PdfError> {
        self.pos += 1;
        let start = self.pos;
        let written = self.regular();
        let mut name = Vec::with_capacity(written.len());
        let mut at = 0;
        while let Some(&byte) = written.get(at) {
            if byte != b'#' {
                name.push(byte);
                at += 1;
                continue;
            }
            let digit = |i: usize| written.get(i).copied().and_then(hex_digit);
            let (Some(high), Some(low)) = (digit(at + 1), digit(at + 2)) else {
                return Err(PdfError::Syntax {
                    offset: start + at,
                    expected: "two hexadecimal digits after #",
                });
            };
            name.push(high << 4 | low);
            at += 3;
        }
        Ok(name)
    }

    /// A number, or the reference it starts.
    fn number(&mut self) -> Result<Object, PdfError> {
        let error = self.expected("a number");
        let token = self.regular();
        let Some(number) = std::str::from_utf8(token).ok().and_then(|t| t.parse().ok()) else {
            let digits = token.strip_prefix(b"-").or(token.strip_prefix(b"+"));
            let digits = digits.unwrap_or(token);
            let periods = digits.split(|b| *b == b'.').count() - 1;
            let only_digits = digits.iter().all(|b| b.is_ascii_digit() || *b == b'.');
            return if only_digits && periods <= 1 && digits.len() > periods {
                Ok(Object::Real(token.to_vec()))
            } else {
                Err(error)
            };
        };
        let after = self.pos;
        if let Some(id) = u32::try_from(number).ok().and_then(|n| self.reference(n)) {
            return Ok(Object::Ref(id));
        }
        self.furthest = self.furthest.max(self.pos);
        self.pos = after;
        Ok(Object::Int(number))
    }

    fn reference(&mut self, number: u32) -> Option<Id> {
        self.skip_blanks_and_comments();
        let generation = u16::try_from(self.unsigned().ok()?).ok()?;
        self.skip_blanks_and_comments();
        (self.regular() == b"R").then_some((number, generation))
    }

    fn hex_string(&mut self) -> Result<Object, PdfError> {
        self.pos += 1;
        let mut digits = Vec::new();
        loop {
            self.skip_blanks();
            if self.eat(">") {
                break;
            }
            let digit = self.peek().and_then(hex_digit);
            digits.push(digit.ok_or_else(|| self.expected("a hexadecimal digit"))?);
            self.pos += 1;
        }
        let bytes = digits.chunks(2);
        let bytes = bytes.map(|pair| pair[0] << 4 | pair.get(1).unwrap_or(&0));
        Ok(Object::Str(bytes.collect()))
    }

    fn literal_string(&mut self) -> Result<Object, PdfError> {
        self.pos += 1;
        let mut open = 1;
        let mut bytes = Vec::new();
        loop {
            let byte = self.next_in_string()?;
            match byte {
                b'\\' => {
                    bytes.extend(self.escape()?);
                    continue;
                }
                b'\r' => {
                    self.eat("\n");
                    bytes.push(b'\n');
                    continue;
                }
                b'(' => open += 1,
                b')' => open -= 1,
                _ => {}
            }
            if open == 0 {
                return Ok(Object::Str(bytes));
            }
            bytes.push(byte);
        }
    }

    fn next_in_string(&mut self) -> Result<u8, PdfError> {
        let byte = self.peek().ok_or_else(|| self.expected(")"))?;
        self.pos += 1;
        Ok(byte)
    }

    /// What follows a backslash in a string; `None` for an escaped line break.
    fn escape(&mut self) -> Result<Option<u8>, PdfError> {
        let byte = match self.next_in_string()? {
            b'n' => b'\n',
            b'r' => b'\r',
            b't' => b'\t',
            b'b' => 8,
            b'f' => 12,
            b'\n' => return Ok(None),
            b'\r' => {
                self.eat("\n");
                return Ok(None);
            }
            digit @ b'0'..=b'7' => self.octal(digit),
            byte => byte,
        };
        Ok(Some(byte))
    }

    /// An octal code of up to three digits; what overflows a byte is dropped.
    fn octal(&mut self, first: u8) -> u8 {
        let mut code = first - b'0';
        for _ in 0..2 {
            match self.peek() {
                Some(digit @ b'0'..=b'7') => code = code << 3 | (digit - b'0'),
                _ => break,
            }
            self.pos += 1;
        }
        code
    }
}

/// The hexadecimal string that `bytes` is, from its `<` to its `>`.
pub(crate) fn hex_string(bytes: &[u8]) -> Option<Vec<u8>> {
    let mut parser = Parser::new(bytes, 0);
    match parser
        .peek()
        .filter(|b| *b == b'<')
        .map(|_| parser.object())
    {
        Some(Ok(Object::Str(string))) if parser.pos == bytes.len() => Some(string),
        _ => None,
    }
}

fn deeper(depth: usize) -> Result<usize, PdfError> {
    if depth == MAX_NESTING {
        return Err(PdfError::Limit("the nesting of objects"));
    }
    Ok(depth + 1)
}

fn hex_digit(b: u8) -> Option<u8> {
    char::from(b)
        .to_digit(16)
        .and_then(|d| u8::try_from(d).ok())
}
