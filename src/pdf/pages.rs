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

/// A box of a page: left, bottom, right and top, in that order whatever the corners given.
pub(crate) type Bounds = [f64; 4];

/// A page with what is seen of it, inherited as the standard says.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Page {
    pub(crate) id: Id,
    pub(crate) visible: Bounds,
    pub(crate) rotate: u16,
    /// The annotations that are objects of their own.
    pub(crate) annotations: Vec<Id>,
    /// The object that is its `/Annots`, if it has one of its own.
    pub(crate) annots: Option<Id>,
}

#[derive(Clone, Default)]
struct Inherited {
    media_box: Option<Bounds>,
    crop_box: Option<Bounds>,
    rotate: Option<u16>,
}

/// Every page, in the order of the tree.
pub(crate) fn all(reader: &Reader<'_>, catalog: &Dict) -> Result<Vec<Page>, PdfError> {
    let root = catalog.get("Pages")?;
    let root = root.ok_or(PdfError::MissingEntry("/Pages"))?.clone();
    let mut stack = vec![(root, Inherited::default(), 1)];
    let mut seen = HashSet::new();
    let mut pages = Vec::new();
    while let Some((node, inherited, depth)) = stack.pop() {
        if depth > super::MAX_NESTING {
            return Err(PdfError::Limit("the nesting of pages"));
        }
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
        reader.budget.spend(node.size())?;
        let inherited = inherit(reader, &node, inherited)?;
        let kids = reader
            .lookup(&node, "Kids")?
            .map(std::borrow::Cow::into_owned);
        match kids {
            None => pages.push(page(reader, id, &node, &inherited)?),
            Some(Object::Array(kids)) => {
                let kids = kids.into_iter().rev();
                stack.extend(kids.map(|kid| (kid, inherited.clone(), depth + 1)));
            }
            Some(_) => return Err(PdfError::InvalidEntry("/Kids")),
        }
    }
    Ok(pages)
}

fn inherit(
    reader: &Reader<'_>,
    node: &Dict,
    mut inherited: Inherited,
) -> Result<Inherited, PdfError> {
    if let Some(bounds) = bounds(reader, node, "MediaBox", "/MediaBox")? {
        if bounds[0] >= bounds[2] || bounds[1] >= bounds[3] {
            return Err(PdfError::InvalidEntry("/MediaBox"));
        }
        inherited.media_box = Some(bounds);
    }
    if let Some(bounds) = bounds(reader, node, "CropBox", "/CropBox")? {
        inherited.crop_box = Some(bounds);
    }
    match reader.lookup(node, "Rotate")?.as_deref() {
        None => {}
        Some(Object::Int(degrees)) if degrees % 90 == 0 => {
            let turned = degrees.rem_euclid(360);
            inherited.rotate = u16::try_from(turned).ok();
        }
        Some(_) => return Err(PdfError::InvalidEntry("/Rotate")),
    }
    Ok(inherited)
}

fn page(reader: &Reader<'_>, id: Id, node: &Dict, inherited: &Inherited) -> Result<Page, PdfError> {
    let media = inherited
        .media_box
        .ok_or(PdfError::MissingEntry("/MediaBox"))?;
    let visible = match inherited.crop_box {
        None => media,
        Some(crop) => {
            let [left, bottom, right, top] = crop;
            let visible = [
                left.max(media[0]),
                bottom.max(media[1]),
                right.min(media[2]),
                top.min(media[3]),
            ];
            if visible[0] >= visible[2] || visible[1] >= visible[3] {
                return Err(PdfError::InvalidEntry("/CropBox"));
            }
            visible
        }
    };
    let (annots, annotations) = annotations(reader, node)?;
    Ok(Page {
        id,
        visible,
        rotate: inherited.rotate.unwrap_or(0),
        annotations,
        annots,
    })
}

/// The object that is the `/Annots`, if it has one of its own, and the annotations in it that do.
fn annotations(reader: &Reader<'_>, node: &Dict) -> Result<(Option<Id>, Vec<Id>), PdfError> {
    let Some(entry) = node.get("Annots")? else {
        return Ok((None, Vec::new()));
    };
    let (id, array) = reader.locate(entry)?;
    match &*array {
        Object::Null => Ok((None, Vec::new())),
        Object::Array(items) => {
            let ids = items.iter().filter_map(|item| match item {
                Object::Ref(id) => Some(*id),
                _ => None,
            });
            Ok((id, ids.collect()))
        }
        _ => Err(PdfError::InvalidEntry("/Annots")),
    }
}

/// The box under `key`, with its corners in order; `None` if there is none.
pub(crate) fn bounds(
    reader: &Reader<'_>,
    dict: &Dict,
    key: &str,
    entry: &'static str,
) -> Result<Option<Bounds>, PdfError> {
    let invalid = PdfError::InvalidEntry(entry);
    let Some(value) = reader.lookup(dict, key)? else {
        return Ok(None);
    };
    let Object::Array(items) = &*value else {
        return Err(invalid);
    };
    let mut numbers = Vec::with_capacity(4);
    for item in items {
        numbers.push(number(&*reader.follow(item)?).ok_or(invalid.clone())?);
    }
    let [a, b, c, d] = numbers[..] else {
        return Err(invalid);
    };
    Ok(Some([a.min(c), b.min(d), a.max(c), b.max(d)]))
}

fn number(object: &Object) -> Option<f64> {
    let number = match object {
        #[allow(clippy::cast_precision_loss)]
        Object::Int(number) => *number as f64,
        Object::Real(text) => std::str::from_utf8(text).ok()?.parse().ok()?,
        _ => return None,
    };
    number.is_finite().then_some(number)
}
