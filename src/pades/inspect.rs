//! The signature fields of a PDF and what their signatures say.

use std::ops::Range;

use crate::ber::Element;
use crate::pdf::{Dict, Id, Object, Pdf, PdfError};

/// A signature field.
#[derive(Debug, Clone)]
pub struct SignatureField {
    pub(super) name: String,
    pub(super) id: Option<Id>,
    pub(super) dict: Dict,
    signed: Option<SignedField>,
}

impl SignatureField {
    /// The full name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The signature or document time stamp it holds.
    #[must_use]
    pub fn signed(&self) -> Option<&SignedField> {
        self.signed.as_ref()
    }
}

/// The signature dictionary of a field.
#[derive(Debug, Clone)]
pub struct SignedField {
    sub_filter: String,
    byte_range: Vec<u64>,
    contents: Vec<u8>,
    pub(super) doc_mdp: Option<i64>,
    pub(super) field_mdp: Vec<Lock>,
}

/// Which fields a signature locks.
#[derive(Debug, Clone)]
pub(super) struct Lock {
    action: Vec<u8>,
    fields: Vec<String>,
}

impl Lock {
    pub(super) fn read(pdf: &Pdf<'_>, dict: &Dict) -> Result<Self, PdfError> {
        let action = pdf.lookup(dict, "Action")?;
        let mut fields = Vec::new();
        if let Some(Object::Array(items)) = pdf.lookup(dict, "Fields")? {
            for item in &items {
                fields.extend(pdf.follow(item)?.as_text());
            }
        }
        Ok(Self {
            action: action
                .and_then(|a| a.as_name().map(<[u8]>::to_vec))
                .ok_or(PdfError::Missing("/Action of a field lock"))?,
            fields,
        })
    }

    pub(super) fn covers(&self, name: &str) -> bool {
        let listed = self.fields.iter().any(|f| {
            name == f
                || name
                    .strip_prefix(f.as_str())
                    .is_some_and(|r| r.starts_with('.'))
        });
        match self.action.as_slice() {
            b"Include" => listed,
            b"Exclude" => !listed,
            _ => true,
        }
    }
}

impl SignedField {
    /// The `/SubFilter`.
    #[must_use]
    pub fn sub_filter(&self) -> &str {
        &self.sub_filter
    }

    /// Whether it is a document time stamp.
    #[must_use]
    pub fn is_time_stamp(&self) -> bool {
        self.sub_filter == "ETSI.RFC3161"
    }

    /// The `/ByteRange`.
    #[must_use]
    pub fn byte_range(&self) -> &[u64] {
        &self.byte_range
    }

    /// The CMS without its padding; `None` if the space was never filled or is not BER.
    #[must_use]
    pub fn cms(&self) -> Option<&[u8]> {
        if self.contents.iter().all(|b| *b == 0) {
            return None;
        }
        Element::first(&self.contents).ok().map(|e| e.raw())
    }

    /// Whether it was reserved and never filled.
    #[must_use]
    pub fn is_unfilled(&self) -> bool {
        self.contents.iter().all(|b| *b == 0)
    }

    /// The `/Contents` string in the file, its delimiters included.
    pub(super) fn hole(&self, bytes: &[u8]) -> Option<Range<usize>> {
        let &[0, start, end, _] = self.byte_range.as_slice() else {
            return None;
        };
        let hole = usize::try_from(start).ok()?..usize::try_from(end).ok()?;
        let text = bytes.get(hole.clone())?;
        (text.starts_with(b"<") && text.ends_with(b">") && text.len() > 2).then_some(hole)
    }

    /// The offset its byte ranges reach.
    pub(super) fn end(&self) -> u64 {
        match self.byte_range.as_slice() {
            [.., start, len] => start.saturating_add(*len),
            _ => u64::MAX,
        }
    }
}

pub(super) fn signature_fields(pdf: &Pdf<'_>) -> Result<Vec<SignatureField>, PdfError> {
    let mut found = Vec::new();
    for field in pdf.fields()?.into_iter().filter(|f| f.signature) {
        let value = field.value.as_ref().map(|v| pdf.follow(v)).transpose()?;
        let signed = match value {
            Some(Object::Dict(dict)) => Some(read(pdf, &dict)?),
            _ => None,
        };
        found.push(SignatureField {
            name: field.name,
            id: field.id,
            dict: field.dict,
            signed,
        });
    }
    Ok(found)
}

fn read(pdf: &Pdf<'_>, dict: &Dict) -> Result<SignedField, PdfError> {
    let sub_filter = pdf.lookup(dict, "SubFilter")?;
    let mut byte_range = Vec::new();
    if let Some(Object::Array(items)) = pdf.lookup(dict, "ByteRange")? {
        for item in &items {
            let n = pdf.follow(item)?.as_int();
            let n = n.and_then(|n| u64::try_from(n).ok());
            byte_range.push(n.ok_or(PdfError::Missing("/ByteRange"))?);
        }
    }
    let contents = match pdf.lookup(dict, "Contents")? {
        Some(Object::Str { bytes, .. }) => bytes,
        _ => Vec::new(),
    };
    let mut signed = SignedField {
        sub_filter: sub_filter
            .and_then(|s| Some(String::from_utf8_lossy(s.as_name()?).into_owned()))
            .unwrap_or_default(),
        byte_range,
        contents,
        doc_mdp: None,
        field_mdp: Vec::new(),
    };
    let Some(Object::Array(references)) = pdf.lookup(dict, "Reference")? else {
        return Ok(signed);
    };
    for reference in &references {
        let Object::Dict(reference) = pdf.follow(reference)? else {
            continue;
        };
        let params = match pdf.lookup(&reference, "TransformParams")? {
            Some(Object::Dict(params)) => params,
            _ => Dict::default(),
        };
        match pdf
            .lookup(&reference, "TransformMethod")?
            .as_ref()
            .and_then(Object::as_name)
        {
            Some(b"DocMDP") => {
                let p = pdf.lookup(&params, "P")?.and_then(|p| p.as_int());
                signed.doc_mdp = Some(p.unwrap_or(2));
            }
            Some(b"FieldMDP") => signed.field_mdp.push(Lock::read(pdf, &params)?),
            _ => {}
        }
    }
    Ok(signed)
}
