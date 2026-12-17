//! The XML declaration (XML 1.0 §2.8), read before the encoding is known.

use super::XmlError;

pub(super) struct Declaration {
    pub(super) encoding: Option<String>,
    /// Where the content after it starts; 0 when there is none.
    pub(super) end: usize,
}

/// Reads the declaration at the start of `text`, whose offsets an error carries.
pub(super) fn read(text: &str) -> Result<Declaration, XmlError> {
    let opens = text.starts_with("<?xml") && text[5..].starts_with(is_space);
    if !opens {
        return Ok(Declaration {
            encoding: None,
            end: 0,
        });
    }
    let mut cursor = Cursor { text, pos: 5 };
    cursor.space();
    cursor.expect("version")?;
    let version = cursor.value()?;
    if version != "1.0" {
        return Err(XmlError::Version(version.to_owned()));
    }
    let mut space = cursor.space();
    let mut encoding = None;
    if space && cursor.text[cursor.pos..].starts_with("encoding") {
        cursor.pos += 8;
        let at = cursor.pos;
        let label = cursor.value()?;
        let valid = label.starts_with(|c: char| c.is_ascii_alphabetic())
            && label
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c));
        if !valid {
            return Err(malformed(at, "invalid encoding name"));
        }
        encoding = Some(label.to_owned());
        space = cursor.space();
    }
    if space && cursor.text[cursor.pos..].starts_with("standalone") {
        cursor.pos += 10;
        let at = cursor.pos;
        if !matches!(cursor.value()?, "yes" | "no") {
            return Err(malformed(at, "standalone is neither yes nor no"));
        }
        cursor.space();
    }
    cursor.expect("?>")?;
    Ok(Declaration {
        encoding,
        end: cursor.pos,
    })
}

struct Cursor<'a> {
    text: &'a str,
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn space(&mut self) -> bool {
        let rest = &self.text[self.pos..];
        let trimmed = rest.trim_start_matches(is_space);
        self.pos += rest.len() - trimmed.len();
        trimmed.len() < rest.len()
    }

    fn expect(&mut self, what: &str) -> Result<(), XmlError> {
        if !self.text[self.pos..].starts_with(what) {
            return Err(malformed(self.pos, "malformed xml declaration"));
        }
        self.pos += what.len();
        Ok(())
    }

    /// `Eq` and a quoted value.
    fn value(&mut self) -> Result<&'a str, XmlError> {
        self.space();
        self.expect("=")?;
        self.space();
        let Some(quote @ ('"' | '\'')) = self.text[self.pos..].chars().next() else {
            return Err(malformed(self.pos, "expected a quote"));
        };
        let start = self.pos + 1;
        let len = self.text[start..]
            .find(quote)
            .ok_or_else(|| malformed(self.pos, "unterminated value"))?;
        self.pos = start + len + 1;
        Ok(&self.text[start..start + len])
    }
}

fn malformed(offset: usize, reason: &'static str) -> XmlError {
    XmlError::Malformed { offset, reason }
}

pub(super) fn is_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\r')
}
