//! The appearance of a stamp (ISO 32000-1, sections 8.10 and 9.4).

use std::fmt::Write as _;

use super::jpeg::{self, Frame};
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
    font: Option<Id>,
    rubric: Option<(Id, Frame)>,
}

impl<'s> Drawing<'s> {
    pub(super) fn new(update: &mut Update<'_>, stamp: &'s Stamp) -> Result<Self, PdfError> {
        let text = win_ansi::encode(&stamp.text.replace(['\r', '\n'], " "));
        // A no-break space shows nothing either.
        let blank = text.iter().all(|byte| matches!(byte, b' ' | 0xa0));
        if blank && stamp.rubric.is_none() {
            return Err(PdfError::EmptyStamp);
        }
        let writable = |size: f64| size > 0.0 && size <= f64::from(f32::MAX);
        if stamp.size.is_some_and(|size| !writable(size)) {
            return Err(PdfError::InvalidFontSize);
        }
        let rubric = match &stamp.rubric {
            Some(file) => Some(embed(update, &file.0)?),
            None => None,
        };
        let font = if blank {
            None
        } else {
            let font = update.new_id()?;
            let dict = Dict::default()
                .with("Type", Object::name("Font"))
                .with("Subtype", Object::name("Type1"))
                .with("BaseFont", Object::name(stamp.font.base_font()))
                .with("Encoding", Object::name("WinAnsiEncoding"));
            update.put(font, Object::Dict(dict));
            Some(font)
        };
        Ok(Self {
            stamp,
            font,
            rubric,
        })
    }

    /// The form that fills a box this wide and high, turned against the rotation of its page.
    pub(super) fn appearance(
        &self,
        update: &mut Update<'_>,
        width: f64,
        height: f64,
        rotate: u16,
    ) -> Result<Id, PdfError> {
        let (width, height) = upright(width, height, rotate);
        let matrix = match rotate {
            90 => [0.0, 1.0, -1.0, 0.0, height, 0.0],
            180 => [-1.0, 0.0, 0.0, -1.0, width, height],
            270 => [0.0, -1.0, 1.0, 0.0, 0.0, width],
            _ => [1.0, 0.0, 0.0, 1.0, 0.0, 0.0],
        };
        let mut resources = Dict::default();
        if let Some(font) = self.font {
            let fonts = Dict::default().with("F", Object::Ref(font));
            resources = resources.with("Font", Object::Dict(fonts));
        }
        if let Some((image, _)) = self.rubric {
            let images = Dict::default().with("Im", Object::Ref(image));
            resources = resources.with("XObject", Object::Dict(images));
        }
        let form = Dict::default()
            .with("Type", Object::name("XObject"))
            .with("Subtype", Object::name("Form"))
            .with("BBox", Object::numbers([0.0, 0.0, width, height]))
            .with("Matrix", Object::numbers(matrix))
            .with("Resources", Object::Dict(resources));
        let id = update.new_id()?;
        update.put(id, Object::Stream(form, self.content(width, height)));
        Ok(id)
    }

    fn content(&self, width: f64, height: f64) -> Vec<u8> {
        let mut content = Vec::new();
        if let Some((_, frame)) = self.rubric {
            let scale = (width / f64::from(frame.width)).min(height / f64::from(frame.height));
            let drawn_width = round(f64::from(frame.width) * scale);
            let drawn_height = round(f64::from(frame.height) * scale);
            let left = round((width - drawn_width) / 2.0);
            let bottom = round((height - drawn_height) / 2.0);
            let drawing =
                format!("q {drawn_width} 0 0 {drawn_height} {left} {bottom} cm\n/Im Do\nQ");
            content.extend(drawing.bytes());
        }
        if self.font.is_some() {
            if !content.is_empty() {
                content.push(b'\n');
            }
            content.extend(self.text(width, height));
        }
        content
    }

    fn layout(&self, width: f64, height: f64) -> Layout {
        let (inner_width, inner_height) = (width - 2.0 * MARGIN, height - 2.0 * MARGIN);
        Layout::new(&self.stamp.text, self.stamp.size, inner_width, inner_height)
    }

    /// Whether the text, drawn in a box this wide and high on a page turned `rotate` degrees, is cut.
    pub(super) fn cuts(&self, width: f64, height: f64, rotate: u16) -> bool {
        let (width, height) = upright(width, height, rotate);
        self.font.is_some() && self.layout(width, height).is_cut()
    }

    fn text(&self, width: f64, height: f64) -> Vec<u8> {
        let layout = self.layout(width, height);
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

/// The width and height of the form that fills a box, which the rotation of its page turns.
fn upright(width: f64, height: f64, rotate: u16) -> (f64, f64) {
    match rotate {
        90 | 270 => (height, width),
        _ => (width, height),
    }
}

/// Adds the JPEG as an image that a form draws, as it comes.
fn embed(update: &mut Update<'_>, file: &[u8]) -> Result<(Id, Frame), PdfError> {
    let frame = jpeg::frame(file)?;
    let space = if frame.components == 1 {
        "DeviceGray"
    } else {
        "DeviceRGB"
    };
    let dict = Dict::default()
        .with("Type", Object::name("XObject"))
        .with("Subtype", Object::name("Image"))
        .with("Width", Object::Int(frame.width.into()))
        .with("Height", Object::Int(frame.height.into()))
        .with("ColorSpace", Object::name(space))
        .with("BitsPerComponent", Object::Int(8))
        .with("Filter", Object::name("DCTDecode"));
    let id = update.new_id()?;
    update.put(id, Object::Stream(dict, file.to_vec()));
    Ok((id, frame))
}
