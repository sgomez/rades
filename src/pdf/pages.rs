//! The page tree (ISO 32000-1, section 7.7.3).

use std::collections::HashSet;

use super::reader::Reader;
use super::{Dict, Id, Object, PdfError};

/// What a page inherits from the nodes above it (ISO 32000-1, table 30).
const INHERITED: [&str; 3] = ["MediaBox", "CropBox", "Rotate"];

/// A page of an open PDF.
#[derive(Debug, Clone)]
pub(crate) struct Page {
    pub(crate) id: Id,
    pub(crate) dict: Dict,
    /// The part of the page that is seen: left, bottom, right and top.
    pub(crate) visible: [f64; 4],
    /// How many degrees it turns clockwise to be seen: 0, 90, 180 or 270.
    pub(crate) rotation: i64,
}

/// The first page of a document and its object number.
pub(super) fn first(reader: &Reader<'_>, catalog: &Dict) -> Result<(Id, Dict), PdfError> {
    let mut found = None;
    walk(reader, catalog, |id, dict, _| {
        found = Some((id, dict));
        Ok(false)
    })?;
    found.ok_or(PdfError::MissingEntry("page"))
}

pub(super) fn all(reader: &Reader<'_>, catalog: &Dict) -> Result<Vec<Page>, PdfError> {
    let mut pages = Vec::new();
    walk(reader, catalog, |id, dict, inherited| {
        pages.push(page(reader, id, dict, inherited)?);
        Ok(true)
    })?;
    Ok(pages)
}

fn page(reader: &Reader<'_>, id: Id, dict: Dict, inherited: &Dict) -> Result<Page, PdfError> {
    let media = rectangle(reader, inherited, "/MediaBox")?;
    let media = media.ok_or(PdfError::MissingEntry("/MediaBox"))?;
    let crop = rectangle(reader, inherited, "/CropBox")?.unwrap_or(media);
    let visible = [
        crop[0].max(media[0]),
        crop[1].max(media[1]),
        crop[2].min(media[2]),
        crop[3].min(media[3]),
    ];
    let rotation = match reader.lookup(inherited, "Rotate")?.as_deref() {
        None => 0,
        Some(Object::Int(degrees)) if degrees % 90 == 0 => degrees.rem_euclid(360),
        Some(_) => return Err(PdfError::InvalidEntry("/Rotate")),
    };
    Ok(Page {
        id,
        dict,
        visible,
        rotation,
    })
}

/// The rectangle in `entry`, with its corners in order.
pub(crate) fn rectangle(
    reader: &Reader<'_>,
    dict: &Dict,
    entry: &'static str,
) -> Result<Option<[f64; 4]>, PdfError> {
    let invalid = PdfError::InvalidEntry(entry);
    let corners = match reader.lookup(dict, &entry[1..])?.as_deref() {
        None => return Ok(None),
        Some(Object::Array(corners)) => corners.clone(),
        Some(_) => return Err(invalid),
    };
    let mut numbers = Vec::new();
    for corner in &corners {
        numbers.push(reader.follow(corner)?.number().ok_or(invalid.clone())?);
    }
    let [a, b, c, d] = numbers[..] else {
        return Err(invalid);
    };
    Ok(Some([a.min(c), b.min(d), a.max(c), b.max(d)]))
}

/// Gives `visit` each page in order, with what it inherits, until it returns false.
fn walk(
    reader: &Reader<'_>,
    catalog: &Dict,
    mut visit: impl FnMut(Id, Dict, &Dict) -> Result<bool, PdfError>,
) -> Result<(), PdfError> {
    let root = catalog.get("Pages")?;
    let root = root.ok_or(PdfError::MissingEntry("/Pages"))?.clone();
    let mut stack = vec![(root, Dict::default())];
    let mut seen = HashSet::new();
    while let Some((node, mut inherited)) = stack.pop() {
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
        for key in INHERITED {
            if let Some(value) = node.get(key)? {
                inherited.set(key, value.clone());
            }
        }
        match kids {
            None => {
                if !visit(id, node, &inherited)? {
                    return Ok(());
                }
            }
            Some(Object::Array(kids)) => {
                let kids = kids.into_iter().rev();
                stack.extend(kids.map(|kid| (kid, inherited.clone())));
            }
            Some(_) => return Err(PdfError::InvalidEntry("/Kids")),
        }
    }
    Ok(())
}
