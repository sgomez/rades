//! The appearance of a stamp (ISO 32000-1, sections 8.10 and 9.4).

use std::fmt::Write as _;

use super::layout::{LEADING, Layout};
use super::{Font, Stamp, win_ansi};
use crate::pdf::{Dict, Id, Object, PdfError, Update, round};

/// The space around the text, in points.
const MARGIN: f64 = 2.0;
/// From the top of a line to its baseline, in parts of the size: accents on capitals fit.
const ASCENT: f64 = 0.85;

impl Font {
    fn base_font(self) -> &'static str {
        match self {
            Self::Courier => "Courier",
        }
    }
}

/// A stamp with the objects that its appearances share.
pub(super) struct Drawing<'s> {
    stamp: &'s Stamp,
    font: Id,
}

impl<'s> Drawing<'s> {
    pub(super) fn new(update: &mut Update<'_>, stamp: &'s Stamp) -> Result<Self, PdfError> {
        let text = win_ansi::encode(&stamp.text.replace(['\r', '\n'], " "));
        // A no-break space shows nothing either.
        if text.iter().all(|byte| matches!(byte, b' ' | 0xa0)) {
            return Err(PdfError::EmptyStamp);
        }
        let writable = |size: f64| size > 0.0 && size <= f64::from(f32::MAX);
        if stamp.size.is_some_and(|size| !writable(size)) {
            return Err(PdfError::InvalidFontSize);
        }
        let font = update.new_id()?;
        let dict = Dict::default()
            .with("Type", Object::name("Font"))
            .with("Subtype", Object::name("Type1"))
            .with("BaseFont", Object::name(stamp.font.base_font()))
            .with("Encoding", Object::name("WinAnsiEncoding"));
        update.put(font, Object::Dict(dict));
        Ok(Self { stamp, font })
    }

    /// The form that fills a box this wide and high, turned against the rotation of its page.
    pub(super) fn appearance(
        &self,
        update: &mut Update<'_>,
        width: f64,
        height: f64,
        rotate: u16,
    ) -> Result<Id, PdfError> {
        let (width, height) = match rotate {
            90 | 270 => (height, width),
            _ => (width, height),
        };
        let matrix = match rotate {
            90 => [0.0, 1.0, -1.0, 0.0, height, 0.0],
            180 => [-1.0, 0.0, 0.0, -1.0, width, height],
            270 => [0.0, -1.0, 1.0, 0.0, 0.0, width],
            _ => [1.0, 0.0, 0.0, 1.0, 0.0, 0.0],
        };
        let fonts = Dict::default().with("F", Object::Ref(self.font));
        let resources = Dict::default().with("Font", Object::Dict(fonts));
        let form = Dict::default()
            .with("Type", Object::name("XObject"))
            .with("Subtype", Object::name("Form"))
            .with("BBox", Object::numbers([0.0, 0.0, width, height]))
            .with("Matrix", Object::numbers(matrix))
            .with("Resources", Object::Dict(resources));
        let id = update.new_id()?;
        update.put(id, Object::Stream(form, self.text(width, height)));
        Ok(id)
    }

    fn text(&self, width: f64, height: f64) -> Vec<u8> {
        let (inner_width, inner_height) = (width - 2.0 * MARGIN, height - 2.0 * MARGIN);
        let layout = Layout::new(&self.stamp.text, self.stamp.size, inner_width, inner_height);
        let size = layout.size;
        let leading = round(size * LEADING / 100.0);
        let baseline = round(height - MARGIN - size * ASCENT);
        let mut start = String::new();
        let _ = writeln!(
            start,
            "BT\n0 g\n/F {size} Tf\n{leading} TL\n{MARGIN} {baseline} Td"
        );
        let mut content = start.into_bytes();
        for line in layout.lines {
            Object::Str(line).write(&mut content);
            content.extend(b" Tj T*\n");
        }
        content.extend(b"ET");
        content
    }
}
