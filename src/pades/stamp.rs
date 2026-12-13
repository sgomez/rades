//! Visible signatures: what is seen of one on the page (ISO 32000-1, section 12.5.5).

mod draw;
mod jpeg;
mod layout;
mod preview;
mod win_ansi;

use super::Rect;
use super::fields::SignatureField;
use super::new_field::Look;
use crate::pdf::{Id, Object, Page, PdfError, Update, round};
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
    /// For a new field the first place holds the signature. In an existing field the stamp takes the
    /// box that the field has and the list is empty; places in it are not supported yet. Several
    /// places are not supported yet either: phase 1 refuses them.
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

    /// The stamp alone as a one-page PDF, to show it while its box is dragged or resized.
    ///
    /// The page is as large as the box, `width` by `height` in the user space of the page it will
    /// be on, and turns by `rotate` degrees as that page does. It is drawn by the code that signs,
    /// so it is what a signature shows; the places of the stamp are not used. Neither the document
    /// nor the certificate are needed, and the same stamp gives the same bytes.
    ///
    /// # Errors
    /// [`Error::Pdf`](crate::Error::Pdf) with the errors that signing gives for the stamp, [`PdfError::EmptyStampBox`]
    /// (page 0) for a box with no area, and [`PdfError::InvalidRotation`] if `rotate` is not a
    /// multiple of 90.
    pub fn preview(&self, width: f64, height: f64, rotate: u16) -> Result<Vec<u8>, crate::Error> {
        Ok(preview::page(self, width, height, rotate)?)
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
        let (rect, width, height) = measure(place.page, place.rect)?;
        let drawing = Drawing::new(update, self)?;
        Ok(Look {
            page: page.id,
            rect: Object::numbers(rect),
            appearance: Some(drawing.appearance(update, width, height, page.rotate)?),
        })
    }

    /// Draws the stamp in the box of the widget of an existing field.
    pub(super) fn draw_in(
        &self,
        update: &mut Update<'_>,
        pages: &[Page],
        field: &SignatureField,
    ) -> Result<Id, PdfError> {
        if !self.places.is_empty() {
            return Err(PdfError::UnsupportedStamp("copies in an existing field"));
        }
        let position = match field.position() {
            Ok(Some(position)) => position,
            Ok(None) => return Err(PdfError::FieldWithoutBox(field.name().to_owned())),
            Err(error) => return Err(error.clone()),
        };
        let page = pages.get(position.page());
        let page = page.ok_or(PdfError::PageNotFound(position.page()))?;
        let (_, width, height) = measure(position.page(), position.rect())?;
        Drawing::new(update, self)?.appearance(update, width, height, page.rotate)
    }
}

/// The corners of a box as they are written, and its width and height; an error if it has no area.
fn measure(page: usize, rect: Rect) -> Result<([f64; 4], f64, f64), PdfError> {
    let Rect {
        left,
        bottom,
        right,
        top,
    } = rect;
    let corners = [left, bottom, right, top].map(round);
    let [left, bottom, right, top] = corners;
    let (width, height) = (round(right - left), round(top - bottom));
    let has_area = |side: f64| side > 0.0 && side.is_finite();
    if !has_area(width) || !has_area(height) {
        return Err(PdfError::EmptyStampBox(page));
    }
    Ok((corners, width, height))
}
