//! Visible signatures: what is seen of one on the page (ISO 32000-1, section 12.5.5).

mod draw;
mod jpeg;
mod layout;
mod win_ansi;

use super::Rect;
use super::new_field::Look;
use crate::pdf::{Object, Page, PdfError, Update, round};
use draw::Drawing;

/// The font of the text of a [`Stamp`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum Font {
    /// Courier, which every reader has, so it is not embedded.
    #[default]
    Courier,
}

/// A page and a box on it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Place {
    page: usize,
    rect: Rect,
}

impl Place {
    /// `page` is an index in [`Document::pages`](super::Document::pages), from 0, and `rect` is in
    /// the user space of that page, whatever its rotation.
    #[must_use]
    pub fn new(page: usize, rect: Rect) -> Self {
        Self { page, rect }
    }
}

/// The bytes of a JPEG, which `Debug` leaves out.
#[derive(Clone, PartialEq)]
struct Rubric(Vec<u8>);

impl std::fmt::Debug for Rubric {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Rubric({} bytes)", self.0.len())
    }
}

/// What a visible signature shows, and where.
///
/// It reads upright on a page turned by its `/Rotate`.
#[derive(Debug, Clone, PartialEq)]
pub struct Stamp {
    places: Vec<Place>,
    text: String,
    rubric: Option<Rubric>,
    font: Font,
    size: Option<f64>,
}

impl Stamp {
    /// A stamp in the first of these places, with nothing to show yet.
    ///
    /// Several places are not supported yet: phase 1 refuses them.
    #[must_use]
    pub fn new(places: impl Into<Vec<Place>>) -> Self {
        Self {
            places: places.into(),
            text: String::new(),
            rubric: None,
            font: Font::default(),
            size: None,
        }
    }

    /// Writes this text, black and left aligned, with its line breaks and others between words
    /// where the box needs them.
    ///
    /// A character that `WinAnsiEncoding` lacks is drawn as `?`, also the accent of a decomposed
    /// letter.
    #[must_use]
    pub fn text(mut self, text: impl Into<String>) -> Self {
        self.text = text.into();
        self
    }

    /// Draws this JPEG behind the text, centred and as large as the box allows with its
    /// proportions kept.
    ///
    /// The file is embedded as it comes, so its EXIF orientation is not applied: the pixels are
    /// drawn as stored. Only 8-bit gray and three-component JPEGs, baseline or progressive, are
    /// accepted; CMYK is an error.
    #[must_use]
    pub fn rubric(mut self, jpeg: impl Into<Vec<u8>>) -> Self {
        self.rubric = Some(Rubric(jpeg.into()));
        self
    }

    /// Writes the text in this font; [`Font::Courier`] by default.
    #[must_use]
    pub fn font(mut self, font: Font) -> Self {
        self.font = font;
        self
    }

    /// Writes the text at this size in points, whatever the box.
    ///
    /// Without it, the text takes the largest size from 12 points down to 5 that fits the box with
    /// no word broken, or with some if none keeps them whole. What does not fit is cut.
    #[must_use]
    pub fn font_size(mut self, points: f64) -> Self {
        self.size = Some(points);
        self
    }

    /// Draws the stamp for the widget of a new field.
    pub(super) fn draw(&self, update: &mut Update<'_>, pages: &[Page]) -> Result<Look, PdfError> {
        let place = match *self.places {
            [] => return Err(PdfError::NoStampPlace),
            [place] => place,
            _ => return Err(PdfError::UnsupportedStamp("on several pages")),
        };
        let page = pages.get(place.page);
        let page = page.ok_or(PdfError::PageNotFound(place.page))?;
        let Rect {
            left,
            bottom,
            right,
            top,
        } = place.rect;
        let [left, bottom, right, top] = [left, bottom, right, top].map(round);
        let (width, height) = (round(right - left), round(top - bottom));
        let has_area = |side: f64| side > 0.0 && side.is_finite();
        if !has_area(width) || !has_area(height) {
            return Err(PdfError::EmptyStampBox(place.page));
        }
        let drawing = Drawing::new(update, self)?;
        Ok(Look {
            page: page.id,
            rect: Object::numbers([left, bottom, right, top]),
            appearance: Some(drawing.appearance(update, width, height, page.rotate)?),
        })
    }
}
