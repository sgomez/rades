//! Visible signatures: what the signer sees on the page (ISO 32000-1, sections 12.5.5 and 12.7.4.5).

mod draw;
mod jpeg;
mod place;
mod win_ansi;

use super::{CertificationLevel, Document};
use crate::Error;
use crate::pdf::{Dict, Object, PdfError, Update};
use draw::Drawing;

pub(super) use place::{add_field, stamp_existing};

/// A page, from 0, and a rectangle in its user space: left, bottom, right and top.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Place {
    /// The page, from 0.
    pub page: usize,
    /// Left, bottom, right and top.
    pub rectangle: [f64; 4],
}

/// What a visible signature shows, and where.
///
/// The first place holds the signature; the others, a copy of the stamp.
#[derive(Debug, Clone, Default)]
pub struct Stamp {
    text: String,
    rubric: Option<Vec<u8>>,
    size: Option<f64>,
    pub(super) places: Vec<Place>,
}

/// What a caller may want to tell the signer before signing.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum StampWarning {
    /// The rectangle of this page is partly or wholly outside what is seen of it.
    OutsidePage(usize),
    /// The font lacks this character, which is drawn as `?`.
    MissingCharacter(char),
    /// The text does not fit in the rectangle of this page, even at the smallest size.
    TextCut(usize),
}

impl Stamp {
    /// A stamp with this text, in Courier, at the largest size that fits.
    #[must_use]
    pub fn new(text: impl Into<String>, places: Vec<Place>) -> Self {
        Self {
            text: text.into(),
            places,
            ..Self::default()
        }
    }

    /// Draws this JPEG behind the text, with its proportions kept.
    #[must_use]
    pub fn rubric(mut self, jpeg: Vec<u8>) -> Self {
        self.rubric = Some(jpeg);
        self
    }

    /// Writes the text at this size, in points, whether or not it fits.
    #[must_use]
    pub fn font_size(mut self, points: f64) -> Self {
        self.size = Some(points);
        self
    }

    /// The stamp alone, as a PDF of one page as large as the box, drawn by the code that signs.
    ///
    /// # Errors
    /// [`Error::Pdf`] with [`PdfError::UnsupportedImage`] if the rubric cannot be used.
    pub fn preview(&self, width: f64, height: f64, rotation: i64) -> Result<Vec<u8>, Error> {
        const EMPTY: &[u8] = include_bytes!("stamp/empty.pdf");
        let pdf = crate::pdf::Pdf::open(EMPTY, None)?;
        let mut update = Update::new(&pdf)?;
        let drawing = Drawing::new(&mut update, self)?;
        let form = drawing.form(&mut update, width, height, rotation)?;
        let content = update.new_id()?;
        let stream = Object::Stream(Dict::default(), b"/S Do".to_vec());
        update.put(content, stream);
        let (id, page) = update.first_page()?;
        let forms = Dict::default().with("S", Object::Ref(form));
        let resources = Dict::default().with("XObject", Object::Dict(forms));
        let page = page
            .with("MediaBox", Object::rectangle([0.0, 0.0, width, height]))
            .with("Rotate", Object::Int(rotation))
            .with("Resources", Object::Dict(resources))
            .with("Contents", Object::Ref(content));
        update.put(id, Object::Dict(page));
        Ok(update.finish()?)
    }
}

impl Document<'_> {
    /// An error if the PDF does not allow the annotations that copies of the stamp are.
    pub(super) fn check_copies(&self, copies: usize) -> Result<(), PdfError> {
        if copies == 0 {
            return Ok(());
        }
        self.check_may_annotate()?;
        if self
            .certifications
            .contains(&CertificationLevel::FormFilling)
        {
            return Err(PdfError::NotPermitted("copies of the stamp"));
        }
        Ok(())
    }

    /// How many degrees each page turns clockwise to be seen, and what is seen of it: left, bottom,
    /// right and top, in its user space.
    ///
    /// # Errors
    /// [`Error::Pdf`] if the pages of the PDF are damaged.
    pub fn pages(&self) -> Result<Vec<(i64, [f64; 4])>, Error> {
        let pages = Update::new(&self.pdf)?.pages()?;
        let facts = pages.iter().map(|page| (page.rotation, page.visible));
        Ok(facts.collect())
    }

    /// What the signer may want to know of a stamp before signing.
    ///
    /// # Errors
    /// [`Error::Pdf`] with [`PdfError::InvalidPlace`] if it names a page that is not there.
    pub fn stamp_warnings(&self, stamp: &Stamp) -> Result<Vec<StampWarning>, Error> {
        let pages = self.pages()?;
        let mut warnings = Vec::new();
        for place in &stamp.places {
            let found = pages.get(place.page);
            let (rotation, seen) = found.ok_or(PdfError::InvalidPlace(place.page))?;
            let [left, bottom, right, top] = place.rectangle;
            if left < seen[0] || bottom < seen[1] || right > seen[2] || top > seen[3] {
                warnings.push(StampWarning::OutsidePage(place.page));
            }
            let (width, height) = draw::upright(right - left, top - bottom, *rotation);
            if draw::Layout::new(&stamp.text, stamp.size, width, height).cut {
                warnings.push(StampWarning::TextCut(place.page));
            }
        }
        let mut missing: Vec<char> = win_ansi::missing(&stamp.text).collect();
        missing.sort_unstable();
        missing.dedup();
        warnings.extend(missing.into_iter().map(StampWarning::MissingCharacter));
        Ok(warnings)
    }
}
