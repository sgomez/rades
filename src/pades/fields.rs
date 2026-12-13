//! The signature fields of a PDF and the dictionaries of their signatures.

use std::borrow::Cow;
use std::collections::HashSet;
use std::ops::Range;

use crate::pdf::{Dict, MAX_NESTING, Object, Pdf, PdfError, Reader, decode_text};

/// A signature field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureField {
    name: String,
    signature: Option<FieldSignature>,
}

impl SignatureField {
    /// The full name: the partial names from the root of the form, joined with periods.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The signature or document time stamp it holds, or `None` if the field is empty.
    #[must_use]
    pub fn signature(&self) -> Option<&FieldSignature> {
        self.signature.as_ref()
    }
}

/// What the `/SubFilter` of a signature says it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SignatureKind {
    /// A CMS signature.
    Signature,
    /// An RFC 3161 token over the PDF.
    DocumentTimeStamp,
    /// A `/SubFilter` rades does not know, or none.
    Unknown,
}

/// The signature dictionary of a signed field, as written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldSignature {
    sub_filter: Option<String>,
    byte_range: Result<Vec<Range<usize>>, PdfError>,
    bytes_follow: bool,
    contents: Vec<u8>,
}

impl FieldSignature {
    /// Whether it is a signature or a document time stamp.
    #[must_use]
    pub fn kind(&self) -> SignatureKind {
        match self.sub_filter() {
            Some("ETSI.CAdES.detached" | "adbe.pkcs7.detached" | "adbe.pkcs7.sha1") => {
                SignatureKind::Signature
            }
            Some("ETSI.RFC3161") => SignatureKind::DocumentTimeStamp,
            _ => SignatureKind::Unknown,
        }
    }

    /// The `/SubFilter`.
    #[must_use]
    pub fn sub_filter(&self) -> Option<&str> {
        self.sub_filter.as_deref()
    }

    /// The `/ByteRange` as offsets into the file; empty if there is none.
    ///
    /// # Errors
    /// [`PdfError::ByteRangePastEnd`] if it reaches past the end of the file, and
    /// [`PdfError::InvalidEntry`] if it is not an array of offsets and lengths.
    pub fn byte_range(&self) -> Result<&[Range<usize>], &PdfError> {
        self.byte_range.as_deref()
    }

    /// Whether the file goes on after the last byte the `/ByteRange` covers; also true if it has no
    /// usable one.
    #[must_use]
    pub fn bytes_follow(&self) -> bool {
        self.bytes_follow
    }

    /// The `/Contents` with its padding; empty if there is none.
    #[must_use]
    pub fn contents(&self) -> &[u8] {
        &self.contents
    }
}

/// The signature fields of the form, in its order, and the full names of all its fields.
pub(super) fn read(pdf: &Pdf<'_>) -> Result<(Vec<SignatureField>, HashSet<String>), PdfError> {
    let mut walk = Walk {
        reader: pdf.reader(),
        end: pdf.bytes.len(),
        seen: HashSet::new(),
        found: Vec::new(),
        names: HashSet::new(),
    };
    walk.form(&pdf.catalog)?;
    Ok((walk.found, walk.names))
}

struct Walk<'p> {
    reader: Reader<'p>,
    end: usize,
    /// The object numbers of the fields and widgets read so far.
    seen: HashSet<u32>,
    found: Vec<SignatureField>,
    /// The full names of all fields, terminal or not.
    names: HashSet<String>,
}

/// A node of the field tree and the way up to the root.
struct Node<'n> {
    name: String,
    dict: &'n Dict,
    parent: Option<&'n Node<'n>>,
}

impl Walk<'_> {
    fn form(&mut self, catalog: &Dict) -> Result<(), PdfError> {
        let Some(form) = self.reader.lookup(catalog, "AcroForm")? else {
            return Ok(());
        };
        let Object::Dict(form) = &*form else {
            return Err(PdfError::InvalidEntry("/AcroForm"));
        };
        for dict in self.children(form, "Fields", "/Fields")? {
            self.field(&dict, None, 1)?;
        }
        Ok(())
    }

    fn children(
        &mut self,
        dict: &Dict,
        key: &str,
        entry: &'static str,
    ) -> Result<Vec<Dict>, PdfError> {
        let invalid = PdfError::InvalidEntry(entry);
        let Some(items) = self.reader.lookup(dict, key)? else {
            return Ok(Vec::new());
        };
        let Object::Array(items) = &*items else {
            return Err(invalid);
        };
        let mut children = Vec::new();
        for item in items {
            match *item {
                Object::Null => continue,
                Object::Ref((object, _)) if !self.seen.insert(object) => {
                    return Err(PdfError::ReferenceLoop { object });
                }
                Object::Ref(_) => {}
                _ => return Err(invalid),
            }
            match self.reader.follow(item)?.into_owned() {
                Object::Null => {}
                Object::Dict(dict) => children.push(dict),
                _ => return Err(invalid),
            }
        }
        Ok(children)
    }

    fn field(
        &mut self,
        dict: &Dict,
        parent: Option<&Node<'_>>,
        depth: usize,
    ) -> Result<(), PdfError> {
        if depth > MAX_NESTING {
            return Err(PdfError::Limit("the nesting of fields"));
        }
        let name = match (parent, self.partial_name(dict)?) {
            (Some(parent), Some(partial)) if !parent.name.is_empty() => {
                format!("{}.{partial}", parent.name)
            }
            (_, partial) => partial.unwrap_or_default(),
        };
        self.reader.budget.spend(name.len())?;
        self.names.insert(name.clone());
        let node = Node { name, dict, parent };
        let mut terminal = true;
        for kid in self.children(dict, "Kids", "/Kids")? {
            // A kid with no partial name is a widget of this field.
            if self.partial_name(&kid)?.is_some() {
                terminal = false;
                self.field(&kid, Some(&node), depth + 1)?;
            }
        }
        if terminal {
            self.terminal(node)?;
        }
        Ok(())
    }

    fn partial_name(&self, dict: &Dict) -> Result<Option<String>, PdfError> {
        match self.reader.lookup(dict, "T")?.as_deref() {
            None => Ok(None),
            Some(Object::Str(partial)) => Ok(Some(decode_text(partial))),
            Some(_) => Err(PdfError::InvalidEntry("/T")),
        }
    }

    fn terminal(&mut self, node: Node<'_>) -> Result<(), PdfError> {
        match self.inherited(&node, "FT")?.as_deref() {
            Some(Object::Name(kind)) if kind == b"Sig" => {}
            None | Some(Object::Name(_)) => return Ok(()),
            Some(_) => return Err(PdfError::InvalidEntry("/FT")),
        }
        let signature = match self.inherited(&node, "V")?.as_deref() {
            None => None,
            Some(Object::Dict(dict)) => Some(self.signature(dict)?),
            Some(_) => return Err(PdfError::InvalidEntry("/V")),
        };
        self.found.push(SignatureField {
            name: node.name,
            signature,
        });
        Ok(())
    }

    fn inherited<'n>(
        &self,
        node: &'n Node<'n>,
        key: &str,
    ) -> Result<Option<Cow<'n, Object>>, PdfError> {
        let mut next = Some(node);
        while let Some(node) = next {
            if let Some(value) = self.reader.lookup(node.dict, key)? {
                return Ok(Some(value));
            }
            next = node.parent;
        }
        Ok(None)
    }

    fn signature(&self, dict: &Dict) -> Result<FieldSignature, PdfError> {
        let sub_filter = match self.reader.lookup(dict, "SubFilter")?.as_deref() {
            None => None,
            Some(Object::Name(name)) => Some(String::from_utf8_lossy(name).into_owned()),
            Some(_) => return Err(PdfError::InvalidEntry("/SubFilter")),
        };
        let byte_range = match self.reader.lookup(dict, "ByteRange")?.as_deref() {
            None => Ok(Vec::new()),
            Some(Object::Array(items)) => self.byte_range(items)?,
            Some(_) => Err(PdfError::InvalidEntry("/ByteRange")),
        };
        let contents = match self.reader.lookup(dict, "Contents")?.map(Cow::into_owned) {
            None => Vec::new(),
            Some(Object::Str(bytes)) => bytes,
            Some(_) => return Err(PdfError::InvalidEntry("/Contents")),
        };
        self.reader.budget.spend(contents.len())?;
        let ranges = byte_range.iter().flatten();
        let covered = ranges.map(|range| range.end).max();
        Ok(FieldSignature {
            sub_filter,
            bytes_follow: covered.unwrap_or(0) < self.end,
            byte_range,
            contents,
        })
    }

    /// The ranges, or what is wrong with them: that does not stop the PDF from opening.
    #[allow(clippy::type_complexity)]
    fn byte_range(
        &self,
        items: &[Object],
    ) -> Result<Result<Vec<Range<usize>>, PdfError>, PdfError> {
        let mut numbers = Vec::with_capacity(items.len());
        for item in items {
            numbers.push(match *self.reader.follow(item)? {
                Object::Int(number) => usize::try_from(number).ok(),
                _ => None,
            });
        }
        let ranges = numbers.chunks(2).map(|pair| {
            let &[Some(start), Some(length)] = pair else {
                return Err(PdfError::InvalidEntry("/ByteRange"));
            };
            match start.checked_add(length) {
                Some(end) if end <= self.end => Ok(start..end),
                _ => Err(PdfError::ByteRangePastEnd),
            }
        });
        Ok(ranges.collect())
    }
}
