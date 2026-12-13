//! The page tree (ISO 32000-1, section 7.7.3).

use std::collections::HashSet;

use super::reader::Reader;
use super::{Dict, Id, Object, PdfError};

/// The first page of a document and its object number.
pub(super) fn first(reader: &Reader<'_>, catalog: &Dict) -> Result<(Id, Dict), PdfError> {
    let root = catalog.get("Pages")?;
    let mut stack = vec![root.ok_or(PdfError::MissingEntry("/Pages"))?.clone()];
    let mut seen = HashSet::new();
    while let Some(node) = stack.pop() {
        let (id, node) = match reader.locate(&node)? {
            (_, node) if *node == Object::Null => continue,
            (Some(id), node) => (id, node.into_owned()),
            (None, _) => return Err(PdfError::InvalidEntry("/Kids")),
        };
        let Object::Dict(node) = node else {
            return Err(PdfError::InvalidEntry("/Kids"));
        };
        if !seen.insert(id) {
            return Err(PdfError::ReferenceLoop { object: id.0 });
        }
        let kids = reader
            .lookup(&node, "Kids")?
            .map(std::borrow::Cow::into_owned);
        let expected = Object::name(if kids.is_some() { "Pages" } else { "Page" });
        if reader
            .lookup(&node, "Type")?
            .is_some_and(|kind| *kind != expected)
        {
            return Err(PdfError::InvalidEntry("/Type"));
        }
        match kids {
            None => return Ok((id, node)),
            Some(Object::Array(kids)) => stack.extend(kids.into_iter().rev()),
            Some(_) => return Err(PdfError::InvalidEntry("/Kids")),
        }
    }
    Err(PdfError::MissingEntry("page"))
}
