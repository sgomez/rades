//! A text in lines that fit a box.

#[cfg(test)]
mod tests;

use super::win_ansi;

/// The sizes tried to fit a text, in points.
const LARGEST: f64 = 12.0;
const SMALLEST: f64 = 5.0;
const STEP: f64 = 0.25;
/// The width of a character and the height of a line, in hundredths of the size.
const ADVANCE: f64 = 60.0;
pub(super) const LEADING: f64 = 115.0;

/// The size of a text and its lines, in `WinAnsiEncoding`.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Layout {
    pub(super) size: f64,
    pub(super) lines: Vec<Vec<u8>>,
    /// Whether the box has room for all of it.
    fits: bool,
    /// Whether a word is split between two lines.
    broken: bool,
}

impl Layout {
    /// Whether the box has no room for all of it, so that some is cut.
    pub(super) fn is_cut(&self) -> bool {
        !self.fits
    }

    /// `text` at `size`, or at the one that fits a box this wide and high.
    pub(super) fn new(text: &str, size: Option<f64>, width: f64, height: f64) -> Self {
        let text = text.replace("\r\n", "\n").replace('\r', "\n");
        let mut layout = match size {
            Some(size) => Self::at(size, &text, width, height),
            None => Self::fitted(&text, width, height),
        };
        layout.lines.truncate(whole(height, LEADING, layout.size));
        layout
    }

    fn fitted(text: &str, width: f64, height: f64) -> Self {
        let smallest = Self::at(SMALLEST, text, width, height);
        let sizes = std::iter::successors(Some(LARGEST), |size| Some(size - STEP));
        let mut layouts = sizes
            .take_while(|size| *size > SMALLEST)
            .map(|size| Self::at(size, text, width, height));
        // What breaks a word at the smallest size breaks it at all.
        let found = layouts.find(|layout| layout.fits && layout.broken == smallest.broken);
        found.unwrap_or(smallest)
    }

    fn at(size: f64, text: &str, width: f64, height: f64) -> Self {
        let columns = whole(width, ADVANCE, size);
        let mut lines = Vec::new();
        let mut broken = false;
        for paragraph in text.trim_end().lines() {
            broken |= wrap(&win_ansi::encode(paragraph), columns, &mut lines);
        }
        Self {
            fits: size * ADVANCE <= width * 100.0
                && size * LEADING <= height * 100.0
                && lines.len() <= whole(height, LEADING, size),
            size,
            lines,
            broken,
        }
    }
}

/// How many parts of so many hundredths of `size` go in `length`; at least one.
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn whole(length: f64, hundredths: f64, size: f64) -> usize {
    (length * 100.0 / (size * hundredths)).max(1.0) as usize
}

/// Adds the lines of `paragraph`, of up to so many `columns`, and tells whether it breaks a word.
fn wrap(paragraph: &[u8], columns: usize, lines: &mut Vec<Vec<u8>>) -> bool {
    let mut broken = false;
    let mut rest = trim_end(paragraph);
    while rest.len() > columns {
        let space = rest[..=columns].iter().rposition(|byte| *byte == b' ');
        let Some(space) = space else {
            broken = true;
            lines.push(rest[..columns].to_vec());
            rest = &rest[columns..];
            continue;
        };
        let line = trim_end(&rest[..space]);
        if !line.is_empty() {
            lines.push(line.to_vec());
        }
        let next = rest[space..].iter().position(|byte| *byte != b' ');
        rest = &rest[space + next.unwrap_or(0)..];
    }
    lines.push(rest.to_vec());
    broken
}

fn trim_end(line: &[u8]) -> &[u8] {
    let end = line.iter().rposition(|byte| *byte != b' ');
    &line[..end.map_or(0, |at| at + 1)]
}
