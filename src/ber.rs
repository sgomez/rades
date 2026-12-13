//! BER input (X.690) as elements that keep their bytes as received, converted to DER on request.

use std::fmt;

use der::Decode;

#[cfg(test)]
mod tests;

/// Levels of nesting an input may have; each countersignature over another takes four.
const MAX_DEPTH: usize = 64;
const CONSTRUCTED: u8 = 0x20;
const OCTET_STRING: u8 = 0x04;
const CONSTRUCTED_OCTET_STRING: u8 = 0x24;
const END_OF_CONTENTS: [u8; 2] = [0, 0];

#[derive(Debug)]
pub(crate) enum Error {
    Truncated,
    MissingEndOfContents,
    UnexpectedEndOfContents,
    IndefinitePrimitive,
    TooDeep,
    MissingElement,
    TrailingData,
    UnexpectedTag { expected: u8, actual: u8 },
    Der(der::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("length beyond the end of the input"),
            Self::MissingEndOfContents => f.write_str("missing end-of-contents"),
            Self::UnexpectedEndOfContents => f.write_str("unexpected end-of-contents"),
            Self::IndefinitePrimitive => f.write_str("indefinite length on a primitive"),
            Self::TooDeep => write!(f, "nested more than {MAX_DEPTH} levels deep"),
            Self::MissingElement => f.write_str("missing element"),
            Self::TrailingData => f.write_str("unexpected data after the last element"),
            Self::UnexpectedTag { expected, actual } => {
                write!(f, "unexpected tag {actual:#04x}, expected {expected:#04x}")
            }
            Self::Der(error) => error.fmt(f),
        }
    }
}

impl From<der::Error> for Error {
    fn from(error: der::Error) -> Self {
        Self::Der(error)
    }
}

pub(crate) type Result<T> = std::result::Result<T, Error>;

/// One element: its identifier, its contents and the whole of it, as received.
#[derive(Clone, Copy)]
pub(crate) struct Element<'a> {
    identifier: &'a [u8],
    contents: &'a [u8],
    raw: &'a [u8],
    depth: usize,
}

impl<'a> Element<'a> {
    /// The only element of `input`.
    pub(crate) fn from_ber(input: &'a [u8]) -> Result<Self> {
        let mut elements = Elements {
            rest: input,
            depth: 0,
        };
        let element = elements.read()?;
        elements.finish()?;
        Ok(element)
    }

    /// The first element of `input`, whatever follows it.
    pub(crate) fn first(input: &'a [u8]) -> Result<Self> {
        Elements {
            rest: input,
            depth: 0,
        }
        .read()
    }

    /// The first identifier byte.
    pub(crate) fn tag(&self) -> u8 {
        self.identifier[0]
    }

    /// The element as received.
    pub(crate) fn raw(&self) -> &'a [u8] {
        self.raw
    }

    /// The bytes after the length.
    pub(crate) fn contents(&self) -> &'a [u8] {
        self.contents
    }

    /// The elements of a constructed element, which must have the tag `expected`.
    pub(crate) fn children(&self, expected: u8) -> Result<Elements<'a>> {
        if self.tag() != expected {
            return Err(Error::UnexpectedTag {
                expected,
                actual: self.tag(),
            });
        }
        Ok(self.elements())
    }

    fn elements(&self) -> Elements<'a> {
        Elements {
            rest: self.contents,
            depth: self.depth + 1,
        }
    }

    /// The bytes of an `OCTET STRING`, its chunks joined.
    pub(crate) fn octets(&self) -> Result<Vec<u8>> {
        let mut octets = Vec::new();
        self.join_octets(&mut octets)?;
        Ok(octets)
    }

    fn join_octets(&self, octets: &mut Vec<u8>) -> Result<()> {
        if self.tag() == OCTET_STRING {
            octets.extend_from_slice(self.contents);
            return Ok(());
        }
        if self.tag() != CONSTRUCTED_OCTET_STRING {
            return Err(Error::UnexpectedTag {
                expected: OCTET_STRING,
                actual: self.tag(),
            });
        }
        for chunk in self.elements() {
            chunk?.join_octets(octets)?;
        }
        Ok(())
    }

    /// The element with definite lengths and joined octet strings; DER stays as it is.
    pub(crate) fn to_der(self) -> Result<Vec<u8>> {
        let (identifier, contents) = if self.tag() == CONSTRUCTED_OCTET_STRING {
            (&[OCTET_STRING][..], self.octets()?)
        } else if self.tag() & CONSTRUCTED == 0 {
            (self.identifier, self.contents.to_vec())
        } else {
            let mut contents = Vec::new();
            for element in self.elements() {
                contents.extend(element?.to_der()?);
            }
            (self.identifier, contents)
        };
        tlv(identifier, &contents)
    }

    /// Decodes the element as a DER type.
    pub(crate) fn decode<T: for<'d> Decode<'d, Error = der::Error>>(self) -> Result<T> {
        Ok(T::from_der(&self.to_der()?)?)
    }
}

/// An element with these contents, its length in DER.
pub(crate) fn tlv(identifier: &[u8], contents: &[u8]) -> Result<Vec<u8>> {
    let mut der = identifier.to_vec();
    der::Encode::encode_to_vec(&der::Length::try_from(contents.len())?, &mut der)?;
    der.extend(contents);
    Ok(der)
}

/// Whether elements in DER that start `depth` levels deep stay within the nesting allowed.
pub(crate) fn fits(der: &[u8], depth: usize) -> bool {
    Elements { rest: der, depth }.all(|element| {
        element.is_ok_and(|e| e.tag() & CONSTRUCTED == 0 || fits(e.contents, depth + 1))
    })
}

/// Consecutive elements at one level.
pub(crate) struct Elements<'a> {
    rest: &'a [u8],
    depth: usize,
}

impl<'a> Elements<'a> {
    /// The next element.
    pub(crate) fn read(&mut self) -> Result<Element<'a>> {
        self.next().ok_or(Error::MissingElement)?
    }

    /// The next element if its tag is `tag`.
    pub(crate) fn read_if(&mut self, tag: u8) -> Result<Option<Element<'a>>> {
        if self.rest.first() == Some(&tag) {
            self.next().transpose()
        } else {
            Ok(None)
        }
    }

    /// Fails if any element is left.
    pub(crate) fn finish(&self) -> Result<()> {
        if self.rest.is_empty() {
            Ok(())
        } else {
            Err(Error::TrailingData)
        }
    }

    fn parse(&mut self) -> Result<Element<'a>> {
        if self.depth >= MAX_DEPTH {
            return Err(Error::TooDeep);
        }
        let input = self.rest;
        if input.starts_with(&END_OF_CONTENTS) {
            return Err(Error::UnexpectedEndOfContents);
        }
        let (identifier, rest) = split_identifier(input)?;
        let (length, rest) = split_length(rest)?;
        let (contents, rest) = match length {
            Some(length) => rest.split_at_checked(length).ok_or(Error::Truncated)?,
            None if identifier[0] & CONSTRUCTED == 0 => return Err(Error::IndefinitePrimitive),
            None => split_end_of_contents(rest, self.depth + 1)?,
        };
        self.rest = rest;
        Ok(Element {
            identifier,
            contents,
            raw: &input[..input.len() - rest.len()],
            depth: self.depth,
        })
    }
}

impl<'a> Iterator for Elements<'a> {
    type Item = Result<Element<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.rest.is_empty() {
            return None;
        }
        let element = self.parse();
        if element.is_err() {
            self.rest = &[];
        }
        Some(element)
    }
}

fn split_identifier(input: &[u8]) -> Result<(&[u8], &[u8])> {
    let first = input.first().ok_or(Error::Truncated)?;
    let mut len = 1;
    if first & 0x1f == 0x1f {
        let last = input[1..].iter().position(|byte| byte & 0x80 == 0);
        len += last.ok_or(Error::Truncated)? + 1;
    }
    Ok(input.split_at(len))
}

/// The length, `None` when indefinite.
fn split_length(input: &[u8]) -> Result<(Option<usize>, &[u8])> {
    let (first, rest) = input.split_first().ok_or(Error::Truncated)?;
    if *first < 0x80 {
        return Ok((Some(usize::from(*first)), rest));
    }
    if *first == 0x80 {
        return Ok((None, rest));
    }
    let (bytes, rest) = rest
        .split_at_checked(usize::from(first & 0x7f))
        .ok_or(Error::Truncated)?;
    let length = bytes.iter().try_fold(0_usize, |length, byte| {
        length.checked_mul(256)?.checked_add(usize::from(*byte))
    });
    Ok((Some(length.ok_or(Error::Truncated)?), rest))
}

/// Splits `input` at the end-of-contents that closes it, skipping those of the elements within.
fn split_end_of_contents(input: &[u8], depth: usize) -> Result<(&[u8], &[u8])> {
    let mut elements = Elements { rest: input, depth };
    loop {
        if let Some(rest) = elements.rest.strip_prefix(&END_OF_CONTENTS) {
            let contents = input.len() - rest.len() - END_OF_CONTENTS.len();
            return Ok((&input[..contents], rest));
        }
        if elements.rest.is_empty() {
            return Err(Error::MissingEndOfContents);
        }
        elements.parse()?;
    }
}
