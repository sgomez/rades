//! Visible signatures: what is seen of one on the page (ISO 32000-1, section 12.5.5).

mod draw;
mod jpeg;
mod layout;
mod preview;
mod win_ansi;

use std::collections::HashSet;

use super::Rect;
use super::fields::SignatureField;
use crate::pdf::{Id, Page, PdfError, Update, round};
use draw::Drawing;

/// The font of the text of a [`Stamp`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum Font {
    /// Courier, which every reader has, so it is not embedded.
    #[default]
    Courier,
}

/// Something a stamp would not show as asked, which never stops a signature.
///
/// `page` is an index in [`Document::pages`](super::Document::pages), from 0.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum StampWarning {
    /// The box is partly outside what is seen of its page, and is signed as it is.
    PartlyOutsidePage {
        /// The page of the box.
        page: usize,
    },
    /// The box is wholly outside what is seen of its page, and is signed as it is.
    OutsidePage {
        /// The page of the box.
        page: usize,
    },
    /// The text has these characters, each once, that `WinAnsiEncoding` lacks and are drawn as `?`.
    MissingCharacters(Vec<char>),
    /// The text does not fit the box, even at 5 points if the size is not fixed, and is cut.
    TextCut {
        /// The page of the box.
        page: usize,
    },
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
    /// A stamp in these places, each on a page of its own, with nothing to show yet.
    ///
    /// For a new field the first place holds the signature, and the others have copies of the stamp.
    /// In an existing field the stamp takes the box that the field has, the list may be empty and
    /// every place in it has a copy.
    ///
    /// It is one signature, however many pages show it: a copy is a `/Stamp` annotation in the same
    /// revision, printable and locked. An earlier signature may forbid copies, with a certification
    /// at [`CertificationLevel::FormFilling`](super::CertificationLevel::FormFilling) or the `/Lock`
    /// of its field.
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

    /// Whether it shows on other pages than that of the field, an existing one or a new one.
    pub(super) fn has_copies(&self, existing_field: bool) -> bool {
        self.places.len() > usize::from(!existing_field)
    }

    /// Draws the stamp for the widget of a new field, and its copies.
    pub(super) fn draw(
        &self,
        update: &mut Update<'_>,
        pages: &[Page],
    ) -> Result<(Drawn, Vec<Drawn>), PdfError> {
        let (first, copies) = self.places.split_first().ok_or(PdfError::NoStampPlace)?;
        self.draw_at(update, pages, *first, copies)
    }

    /// Draws the stamp in the box of the widget of an existing field, and its copies.
    pub(super) fn draw_in(
        &self,
        update: &mut Update<'_>,
        pages: &[Page],
        field: &SignatureField,
    ) -> Result<(Drawn, Vec<Drawn>), PdfError> {
        let position = match field.position() {
            Ok(Some(position)) => position,
            Ok(None) => return Err(PdfError::FieldWithoutBox(field.name().to_owned())),
            Err(error) => return Err(error.clone()),
        };
        let own = Place::new(position.page(), position.rect());
        self.draw_at(update, pages, own, &self.places)
    }

    fn draw_at(
        &self,
        update: &mut Update<'_>,
        pages: &[Page],
        own: Place,
        copies: &[Place],
    ) -> Result<(Drawn, Vec<Drawn>), PdfError> {
        let (own, copies) = resolve(pages, own, copies)?;
        let drawing = Drawing::new(update, self)?;
        let mut draw = |(page, (rect, width, height)): (&Page, _)| {
            Ok(Drawn {
                page: page.id,
                rect,
                appearance: drawing.appearance(update, width, height, page.rotate)?,
            })
        };
        let own = draw(own)?;
        let copies = copies.into_iter().map(draw).collect::<Result<_, _>>()?;
        Ok((own, copies))
    }

    /// What signing this stamp would refuse, and what it would not show as asked.
    ///
    /// `field` is the existing field it goes in, if any, whose box is the first place.
    pub(super) fn check(
        &self,
        update: &mut Update<'_>,
        pages: &[Page],
        field: Option<&SignatureField>,
    ) -> Result<Vec<StampWarning>, PdfError> {
        let (own, copies) = match field {
            None => {
                let (first, copies) = self.places.split_first().ok_or(PdfError::NoStampPlace)?;
                (*first, copies)
            }
            Some(field) => match field.position() {
                Ok(Some(position)) => (Place::new(position.page(), position.rect()), &*self.places),
                Ok(None) => return Err(PdfError::FieldWithoutBox(field.name().to_owned())),
                Err(error) => return Err(error.clone()),
            },
        };
        let places: Vec<Place> = std::iter::once(own).chain(copies.iter().copied()).collect();
        let (head, tail) = resolve(pages, own, copies)?;
        let drawing = Drawing::new(update, self)?;
        let mut warnings = Vec::new();
        let mut cut = Vec::new();
        for (place, (page, (_, width, height))) in
            places.iter().zip(std::iter::once(head).chain(tail))
        {
            let (seen, rect) = (page.visible, place.rect);
            let apart = rect.right <= seen[0]
                || rect.left >= seen[2]
                || rect.top <= seen[1]
                || rect.bottom >= seen[3];
            let within = rect.left >= seen[0]
                && rect.right <= seen[2]
                && rect.bottom >= seen[1]
                && rect.top <= seen[3];
            if apart {
                warnings.push(StampWarning::OutsidePage { page: place.page });
            } else if !within {
                warnings.push(StampWarning::PartlyOutsidePage { page: place.page });
            }
            if drawing.cuts(width, height, page.rotate) {
                cut.push(StampWarning::TextCut { page: place.page });
            }
        }
        let missing = win_ansi::missing(&self.text);
        if !missing.is_empty() {
            warnings.push(StampWarning::MissingCharacters(missing));
        }
        warnings.extend(cut);
        Ok(warnings)
    }
}

/// What a page and a box give once checked, as `draw_at` needs them.
type Resolved<'p> = (&'p Page, ([f64; 4], f64, f64));

/// Finds the page of each place and measures its box; an error for what phase 1 refuses.
fn resolve<'p>(
    pages: &'p [Page],
    own: Place,
    copies: &[Place],
) -> Result<(Resolved<'p>, Vec<Resolved<'p>>), PdfError> {
    let mut used = HashSet::new();
    let mut check = |place: &Place| {
        let page = pages.get(place.page);
        let page = page.ok_or(PdfError::PageNotFound(place.page))?;
        if !used.insert(place.page) {
            return Err(PdfError::RepeatedStampPage(place.page));
        }
        Ok((page, measure(place.page, place.rect)?))
    };
    let own = check(&own)?;
    let copies = copies.iter().map(check).collect::<Result<_, _>>()?;
    Ok((own, copies))
}

/// The stamp as drawn for one page.
pub(super) struct Drawn {
    pub(super) page: Id,
    pub(super) rect: [f64; 4],
    pub(super) appearance: Id,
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
