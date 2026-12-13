//! The pages of a PDF and where its signature fields are.

use crate::pdf::{self, Dict, Id, Object, PdfError, Reader};

/// A rectangle in the user space of a page, with its corners in order.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Rect {
    pub(super) left: f64,
    pub(super) bottom: f64,
    pub(super) right: f64,
    pub(super) top: f64,
}

impl Rect {
    /// The rectangle between two opposite corners, given in any order.
    #[must_use]
    pub fn new(x1: f64, y1: f64, x2: f64, y2: f64) -> Self {
        Self {
            left: x1.min(x2),
            bottom: y1.min(y2),
            right: x1.max(x2),
            top: y1.max(y2),
        }
    }

    fn of([left, bottom, right, top]: pdf::Bounds) -> Self {
        Self::new(left, bottom, right, top)
    }

    /// The smallest x.
    #[must_use]
    pub fn left(&self) -> f64 {
        self.left
    }

    /// The smallest y.
    #[must_use]
    pub fn bottom(&self) -> f64 {
        self.bottom
    }

    /// The largest x.
    #[must_use]
    pub fn right(&self) -> f64 {
        self.right
    }

    /// The largest y.
    #[must_use]
    pub fn top(&self) -> f64 {
        self.top
    }
}

/// A page: what is seen of it and how it is turned, whether it says so itself or inherits it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Page {
    visible: Rect,
    rotate: u16,
}

impl Page {
    /// The `/MediaBox` intersected with the `/CropBox`.
    #[must_use]
    pub fn visible(&self) -> Rect {
        self.visible
    }

    /// The `/Rotate` in degrees clockwise: 0, 90, 180 or 270.
    #[must_use]
    pub fn rotate(&self) -> u16 {
        self.rotate
    }
}

/// Where a signature field is.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FieldPosition {
    page: usize,
    rect: Rect,
}

impl FieldPosition {
    /// The index of the page in [`Document::pages`](super::Document::pages), from 0.
    #[must_use]
    pub fn page(&self) -> usize {
        self.page
    }

    /// The `/Rect` of the widget.
    #[must_use]
    pub fn rect(&self) -> Rect {
        self.rect
    }
}

pub(super) type Pages = Result<Vec<pdf::Page>, PdfError>;

pub(super) fn read(reader: &Reader<'_>, catalog: &Dict) -> Pages {
    pdf::pages(reader, catalog)
}

pub(super) fn public(pages: &Pages) -> Result<Vec<Page>, PdfError> {
    let page = |page: &pdf::Page| Page {
        visible: Rect::of(page.visible),
        rotate: page.rotate,
    };
    pages
        .as_ref()
        .map(|pages| pages.iter().map(page).collect())
        .map_err(Clone::clone)
}

/// The widget of a signature field: what places it on a page.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Widget {
    id: Option<Id>,
    page: Option<Id>,
    rect: Option<pdf::Bounds>,
}

impl Widget {
    pub(super) fn read(reader: &Reader<'_>, id: Option<Id>, dict: &Dict) -> Result<Self, PdfError> {
        let page = match dict.get("P")? {
            None | Some(Object::Null) => None,
            Some(Object::Ref(page)) => Some(*page),
            Some(_) => return Err(PdfError::InvalidEntry("/P")),
        };
        let rect = pdf::bounds(reader, dict, "Rect", "/Rect")?;
        Ok(Self { id, page, rect })
    }
}

impl Widget {
    pub(super) fn id(&self) -> Option<Id> {
        self.id
    }
}

pub(super) fn position(
    pages: &Pages,
    widget: &Result<Widget, PdfError>,
) -> Result<Option<FieldPosition>, PdfError> {
    let widget = widget.as_ref().map_err(Clone::clone)?;
    let Some(rect) = widget.rect else {
        return Ok(None);
    };
    let pages = pages.as_ref().map_err(Clone::clone)?;
    let index = match (widget.page, widget.id) {
        (Some(page), _) => {
            let found = pages.iter().position(|candidate| candidate.id == page);
            Some(found.ok_or(PdfError::InvalidEntry("/P"))?)
        }
        (None, Some(id)) => pages.iter().position(|page| page.annotations.contains(&id)),
        (None, None) => None,
    };
    Ok(index.map(|page| FieldPosition {
        page,
        rect: Rect::of(rect),
    }))
}
