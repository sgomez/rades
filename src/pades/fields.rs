//! The signature fields of a PDF and the dictionaries of their signatures.

use std::borrow::Cow;
use std::collections::HashSet;
use std::ops::Range;

use super::certification::{self, CertificationLevel};
use super::content::{self, SignatureContent};
use super::lock::{self, Locks};
use super::pages::{self, FieldPosition, Pages};
use crate::SigningTime;
use crate::pdf::{Dict, Id, MAX_NESTING, Object, Pdf, PdfError, Reader, decode_text, unix_seconds};

/// A signature field.
#[derive(Debug, Clone, PartialEq)]
pub struct SignatureField {
    name: String,
    signature: Option<FieldSignature>,
    /// The object of the terminal field; none if it is a direct object.
    object: Option<Id>,
    /// The object that holds the dictionary of its signature.
    holder: Option<Id>,
    /// What its signature locks, or what is wrong with it: that does not stop the PDF from opening.
    locks: Result<Locks, PdfError>,
    widget: Result<pages::Widget, PdfError>,
    position: Result<Option<FieldPosition>, PdfError>,
}

impl SignatureField {
    pub(super) fn locks(&self) -> Result<&Locks, PdfError> {
        self.locks.as_ref().map_err(Clone::clone)
    }

    pub(super) fn place(&mut self, pages: &Pages) {
        self.position = pages::position(pages, &self.widget);
    }

    /// The page and the box of its widget, or `None` if it has none.
    ///
    /// # Errors
    /// [`PdfError`] if the page tree, the `/Rect` or the `/P` is damaged: that does not stop the
    /// PDF from opening.
    pub fn position(&self) -> Result<Option<&FieldPosition>, &PdfError> {
        self.position.as_ref().map(Option::as_ref)
    }

    /// The object of the widget, which is the field itself if it is merged with it.
    pub(super) fn widget(&self) -> Result<Id, PdfError> {
        let widget = self.widget.as_ref().map_err(Clone::clone)?;
        widget
            .id()
            .ok_or_else(|| PdfError::DirectField(self.name.clone()))
    }

    pub(super) fn holder(&self) -> Option<Id> {
        self.holder
    }

    pub(super) fn object(&self) -> Option<Id> {
        self.object
    }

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
    content: SignatureContent,
    texts: Texts,
    signing_time: Option<SigningTime>,
    certification: Option<CertificationLevel>,
}

/// The texts of a signature dictionary.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Texts {
    reason: Option<String>,
    location: Option<String>,
    contact_info: Option<String>,
    name: Option<String>,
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

    /// Whether the `/SubFilter` allows a PAdES baseline signature: only `ETSI.CAdES.detached`.
    ///
    /// It says nothing about whether the signature is one.
    #[must_use]
    pub fn is_pades_baseline(&self) -> bool {
        self.sub_filter() == Some("ETSI.CAdES.detached")
    }

    /// The `/Contents` decoded, or left raw with the reason.
    #[must_use]
    pub fn content(&self) -> &SignatureContent {
        &self.content
    }

    /// The `/Reason`.
    #[must_use]
    pub fn reason(&self) -> Option<&str> {
        self.texts.reason.as_deref()
    }

    /// The `/Location`.
    #[must_use]
    pub fn location(&self) -> Option<&str> {
        self.texts.location.as_deref()
    }

    /// The `/ContactInfo`.
    #[must_use]
    pub fn contact_info(&self) -> Option<&str> {
        self.texts.contact_info.as_deref()
    }

    /// The `/Name` of the signer.
    #[must_use]
    pub fn name(&self) -> Option<&str> {
        self.texts.name.as_deref()
    }

    /// The `/M`; `None` if there is none or it is not a date.
    #[must_use]
    pub fn signing_time(&self) -> Option<SigningTime> {
        self.signing_time
    }

    pub(super) fn certification(&self) -> Option<CertificationLevel> {
        self.certification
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

/// The form of a PDF.
pub(super) struct Form {
    pub(super) fields: Vec<SignatureField>,
    /// The full names of all fields, terminal or not.
    pub(super) names: HashSet<String>,
    /// The objects that hold the `/Kids` of a field.
    pub(super) kids: HashSet<Id>,
    pub(super) xfa: bool,
}

/// The signature fields of the form of `pdf`, in its order, through a `reader` of it.
pub(super) fn read(pdf: &Pdf<'_>, reader: Reader<'_>) -> Result<Form, PdfError> {
    let mut walk = Walk {
        reader,
        end: pdf.bytes.len(),
        seen: HashSet::new(),
        found: Vec::new(),
        names: HashSet::new(),
        kids: HashSet::new(),
        xfa: false,
    };
    walk.form(&pdf.catalog)?;
    Ok(Form {
        fields: walk.found,
        names: walk.names,
        kids: walk.kids,
        xfa: walk.xfa,
    })
}

struct Walk<'p> {
    reader: Reader<'p>,
    end: usize,
    /// The object numbers of the fields and widgets read so far.
    seen: HashSet<u32>,
    found: Vec<SignatureField>,
    /// The full names of all fields, terminal or not.
    names: HashSet<String>,
    kids: HashSet<Id>,
    xfa: bool,
}

/// A node of the field tree and the way up to the root.
struct Node<'n> {
    name: String,
    id: Option<Id>,
    dict: &'n Dict,
    parent: Option<&'n Node<'n>>,
}

/// An entry of a field, which may be of one above it.
struct Inherited<'n> {
    value: Cow<'n, Object>,
    /// The object that holds the value.
    holder: Option<Id>,
}

impl Walk<'_> {
    fn form(&mut self, catalog: &Dict) -> Result<(), PdfError> {
        let Some(form) = self.reader.lookup(catalog, "AcroForm")? else {
            return Ok(());
        };
        let Object::Dict(form) = &*form else {
            return Err(PdfError::InvalidEntry("/AcroForm"));
        };
        self.xfa = self.reader.lookup(form, "XFA")?.is_some();
        for (id, dict) in self.children(form, "Fields", "/Fields")? {
            self.field(&dict, id, None, 1)?;
        }
        Ok(())
    }

    fn children(
        &mut self,
        dict: &Dict,
        key: &str,
        entry: &'static str,
    ) -> Result<Vec<(Option<Id>, Dict)>, PdfError> {
        let invalid = PdfError::InvalidEntry(entry);
        let Some(value) = dict.get(key)? else {
            return Ok(Vec::new());
        };
        let (array, items) = self.reader.locate(value)?;
        let Object::Array(items) = &*items else {
            return if matches!(*items, Object::Null) {
                Ok(Vec::new())
            } else {
                Err(invalid)
            };
        };
        if key == "Kids" {
            self.kids.extend(array);
        }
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
            let id = match *item {
                Object::Ref(id) => Some(id),
                _ => None,
            };
            match self.reader.follow(item)?.into_owned() {
                Object::Null => {}
                Object::Dict(dict) => children.push((id, dict)),
                _ => return Err(invalid),
            }
        }
        Ok(children)
    }

    fn field(
        &mut self,
        dict: &Dict,
        id: Option<Id>,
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
        let node = Node {
            name,
            id,
            dict,
            parent,
        };
        let mut terminal = true;
        let mut widgets = Vec::new();
        for (kid_id, kid) in self.children(dict, "Kids", "/Kids")? {
            // A kid with no partial name is a widget of this field.
            if self.partial_name(&kid)?.is_some() {
                terminal = false;
                self.field(&kid, kid_id, Some(&node), depth + 1)?;
            } else {
                widgets.push((kid_id, kid));
            }
        }
        if terminal {
            self.terminal(node, widgets.first())?;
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

    fn terminal(
        &mut self,
        node: Node<'_>,
        widget: Option<&(Option<Id>, Dict)>,
    ) -> Result<(), PdfError> {
        let kind = self.inherited(&node, "FT")?;
        match kind.as_ref().map(|kind| &*kind.value) {
            Some(Object::Name(kind)) if kind == b"Sig" => {}
            None | Some(Object::Name(_)) => return Ok(()),
            Some(_) => return Err(PdfError::InvalidEntry("/FT")),
        }
        let value = self.inherited(&node, "V")?;
        let holder = value.as_ref().and_then(|value| value.holder);
        let (signature, locks) = match value.as_ref().map(|value| &*value.value) {
            None => (None, Ok(Locks::default())),
            Some(Object::Dict(dict)) => (
                Some(self.signature(dict)?),
                lock::of_signed(&self.reader, node.dict, dict),
            ),
            Some(_) => return Err(PdfError::InvalidEntry("/V")),
        };
        let (id, dict) = widget.map_or((node.id, node.dict), |(id, dict)| (*id, dict));
        let widget = pages::Widget::read(&self.reader, id, dict);
        self.found.push(SignatureField {
            widget,
            position: Ok(None),
            name: node.name,
            object: node.id,
            holder,
            signature,
            locks,
        });
        Ok(())
    }

    fn inherited<'n>(
        &self,
        node: &'n Node<'n>,
        key: &str,
    ) -> Result<Option<Inherited<'n>>, PdfError> {
        let mut next = Some(node);
        while let Some(node) = next {
            self.reader.budget.spend(node.dict.len())?;
            if let Some(value) = node.dict.get(key)? {
                let (id, value) = self.reader.locate(value)?;
                if *value != Object::Null {
                    let holder = id.or(node.id);
                    return Ok(Some(Inherited { value, holder }));
                }
            }
            next = node.parent;
        }
        Ok(None)
    }

    fn signature(&self, dict: &Dict) -> Result<FieldSignature, PdfError> {
        // Fields may share it, and each one keeps a copy.
        self.reader.budget.spend(dict.size())?;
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
        let texts = Texts {
            reason: self.text(dict, "Reason")?,
            location: self.text(dict, "Location")?,
            contact_info: self.text(dict, "ContactInfo")?,
            name: self.text(dict, "Name")?,
        };
        let signing_time = match self.reader.lookup(dict, "M")?.as_deref() {
            Some(Object::Str(date)) => unix_seconds(&decode_text(date)),
            _ => None,
        };
        let signing_time = signing_time.and_then(|s| SigningTime::from_unix_seconds(s).ok());
        let ranges = byte_range.iter().flatten();
        let covered = ranges.map(|range| range.end).max();
        Ok(FieldSignature {
            content: content::read(sub_filter.as_deref(), &contents),
            texts,
            signing_time,
            certification: certification::of_signature(&self.reader, dict)?,
            sub_filter,
            bytes_follow: covered.unwrap_or(0) < self.end,
            byte_range,
            contents,
        })
    }

    fn text(&self, dict: &Dict, key: &str) -> Result<Option<String>, PdfError> {
        match self.reader.lookup(dict, key)?.as_deref() {
            None => Ok(None),
            Some(Object::Str(text)) => Ok(Some(decode_text(text))),
            Some(_) => Err(PdfError::InvalidEntry("a text of the signature")),
        }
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
