//! The appearance of a stamp: the rubric and, over it, the text in Courier.

use std::fmt::Write as _;

use super::jpeg::Jpeg;
use super::{Stamp, win_ansi};
use crate::pdf::{Dict, Id, Object, PdfError, Update};

/// What every character of Courier advances, and its line, in parts of the font size.
const ADVANCE: f64 = 0.6;
const LEADING: f64 = 1.15;
/// How far the first baseline is from the top, so that accents on capitals fit.
const ASCENT: f64 = 0.85;
/// The space around the text, in points.
const MARGIN: f64 = 2.0;
/// The smallest size that is tried, and the smallest one that does not cut words.
const SMALLEST: f64 = 2.0;
const SMALLEST_WHOLE: f64 = 5.0;
const STEP: f64 = 0.25;

/// The lines of a text in a box and the size to write them at.
pub(super) struct Layout {
    pub(super) size: f64,
    pub(super) lines: Vec<String>,
    /// Whether some text is left out of the box.
    pub(super) cut: bool,
}

impl Layout {
    pub(super) fn new(text: &str, size: Option<f64>, width: f64, height: f64) -> Self {
        let (width, height) = (width - 2.0 * MARGIN, height - 2.0 * MARGIN);
        let at = |size: f64| {
            let columns = (width / (size * ADVANCE)).floor().max(1.0);
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let (lines, broken) = wrap(text, columns as usize);
            #[allow(clippy::cast_precision_loss)]
            let cut = size * ADVANCE > width || lines.len() as f64 * LEADING * size > height;
            (Self { size, lines, cut }, broken)
        };
        if let Some(size) = size {
            return at(size).0;
        }
        let mut size = ((height / LEADING) / STEP).floor() * STEP;
        let mut with_broken_words = None;
        while size >= SMALLEST {
            let (layout, broken) = at(size);
            if !layout.cut {
                if !broken && size >= SMALLEST_WHOLE {
                    return layout;
                }
                with_broken_words.get_or_insert(layout);
            }
            size -= STEP;
        }
        with_broken_words.unwrap_or_else(|| at(SMALLEST).0)
    }
}

/// `text` in lines of so many `columns`, and whether a word had to be broken.
fn wrap(text: &str, columns: usize) -> (Vec<String>, bool) {
    let mut lines = Vec::new();
    let mut broken = false;
    for paragraph in text.lines() {
        let mut line = String::new();
        let mut used = 0;
        for word in paragraph.split_whitespace() {
            let mut word: Vec<char> = word.chars().collect();
            if used > 0 && used + 1 + word.len() > columns {
                lines.push(std::mem::take(&mut line));
                used = 0;
            }
            if used > 0 {
                line.push(' ');
                used += 1;
            }
            while word.len() > columns {
                broken = true;
                let rest = word.split_off(columns);
                lines.push(word.into_iter().collect());
                word = rest;
            }
            used += word.len();
            line.extend(word);
        }
        lines.push(line);
    }
    (lines, broken)
}

/// The width and the height of a box as it is seen on a page that turns `rotation` degrees.
pub(super) fn upright(width: f64, height: f64, rotation: i64) -> (f64, f64) {
    if rotation % 180 == 0 {
        (width, height)
    } else {
        (height, width)
    }
}

/// What the appearances of a stamp share: the font and the image.
pub(super) struct Drawing<'s> {
    stamp: &'s Stamp,
    font: Id,
    rubric: Option<(Id, Jpeg)>,
}

impl<'s> Drawing<'s> {
    pub(super) fn new(update: &mut Update<'_>, stamp: &'s Stamp) -> Result<Self, PdfError> {
        let font = update.new_id()?;
        let courier = Dict::default()
            .with("Type", Object::name("Font"))
            .with("Subtype", Object::name("Type1"))
            .with("BaseFont", Object::name("Courier"))
            .with("Encoding", Object::name("WinAnsiEncoding"));
        update.put(font, Object::Dict(courier));
        let rubric = match &stamp.rubric {
            None => None,
            Some(bytes) => {
                let jpeg = Jpeg::read(bytes)?;
                let id = update.new_id()?;
                update.put(id, jpeg.image(bytes));
                Some((id, jpeg))
            }
        };
        Ok(Self {
            stamp,
            font,
            rubric,
        })
    }

    /// The appearance for a box of this width and height in the user space of a page that turns
    /// `rotation` degrees: it reads upright once turned.
    pub(super) fn form(
        &self,
        update: &mut Update<'_>,
        width: f64,
        height: f64,
        rotation: i64,
    ) -> Result<Id, PdfError> {
        let (w, h) = upright(width, height, rotation);
        let matrix = match rotation {
            90 => [0.0, 1.0, -1.0, 0.0, h, 0.0],
            180 => [-1.0, 0.0, 0.0, -1.0, w, h],
            270 => [0.0, -1.0, 1.0, 0.0, 0.0, w],
            _ => [1.0, 0.0, 0.0, 1.0, 0.0, 0.0],
        };
        let fonts = Dict::default().with("F", Object::Ref(self.font));
        let mut resources = Dict::default().with("Font", Object::Dict(fonts));
        let mut content = Vec::new();
        if let Some((id, jpeg)) = &self.rubric {
            let images = Dict::default().with("I", Object::Ref(*id));
            resources.set("XObject", Object::Dict(images));
            let (iw, ih) = (f64::from(jpeg.width), f64::from(jpeg.height));
            let scale = (w / iw).min(h / ih);
            let (iw, ih) = (iw * scale, ih * scale);
            let (x, y) = ((w - iw) / 2.0, (h - ih) / 2.0);
            content.extend(format!("q {iw:.3} 0 0 {ih:.3} {x:.3} {y:.3} cm /I Do Q\n").bytes());
        }
        if !self.stamp.text.is_empty() {
            self.text(w, h, &mut content);
        }
        let dict = Dict::default()
            .with("Type", Object::name("XObject"))
            .with("Subtype", Object::name("Form"))
            .with("BBox", Object::rectangle([0.0, 0.0, w, h]))
            .with("Matrix", Object::numbers(&matrix))
            .with("Resources", Object::Dict(resources));
        let id = update.new_id()?;
        update.put(id, Object::Stream(dict, content));
        Ok(id)
    }

    fn text(&self, width: f64, height: f64, content: &mut Vec<u8>) {
        let layout = Layout::new(&self.stamp.text, self.stamp.size, width, height);
        let (size, leading) = (layout.size, layout.size * LEADING);
        let top = height - MARGIN - size * ASCENT;
        let mut head = String::new();
        let _ = writeln!(
            head,
            "BT 0 g /F {size:.2} Tf {leading:.3} TL {MARGIN} {top:.3} Td"
        );
        content.extend(head.bytes());
        for line in layout.lines {
            Object::Str(win_ansi::encode(&line)).write(content);
            content.extend(b" Tj T*\n");
        }
        content.extend(b"ET");
    }
}
