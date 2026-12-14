//! The header of a JPEG, which a PDF embeds as it comes (ISO 32000-1, section 7.4.8).

#[cfg(test)]
mod tests;

use crate::pdf::PdfError;

/// What `DCTDecode` needs to know of a JPEG that the file does not hold for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Frame {
    pub(super) width: u16,
    pub(super) height: u16,
    pub(super) components: u8,
}

const START_OF_SCAN: u8 = 0xda;
const END_OF_IMAGE: u8 = 0xd9;

/// The frame of `file`, if a PDF can hold it.
pub(super) fn frame(file: &[u8]) -> Result<Frame, PdfError> {
    if !file.starts_with(&[0xff, 0xd8]) {
        return Err(PdfError::DamagedRubric(
            "it does not start with a jpeg marker",
        ));
    }
    let cut = PdfError::DamagedRubric("a segment is cut short");
    let mut found = None;
    let mut at = 2;
    let rest = loop {
        let [0xff, marker] = *file
            .get(at..at + 2)
            .ok_or(PdfError::DamagedRubric("it has no start of scan"))?
        else {
            return Err(PdfError::DamagedRubric(
                "a marker is not where it should be",
            ));
        };
        at += 2;
        match marker {
            // Fill bytes, and markers with no segment.
            0xff => at -= 1,
            0x00 | 0x01 | 0xd0..=0xd8 => {}
            END_OF_IMAGE => break &file[at - 2..],
            _ => {
                let length = file.get(at..at + 2).ok_or_else(|| cut.clone())?;
                let length = usize::from(u16::from_be_bytes([length[0], length[1]]));
                let segment = file.get(at + 2..at + length).ok_or_else(|| cut.clone())?;
                match marker {
                    0xc0..=0xc2 if found.is_none() => found = Some(read(segment)?),
                    0xc3 => return Err(PdfError::UnsupportedRubric("is lossless")),
                    0xc5..=0xc7 | 0xcd..=0xcf => {
                        return Err(PdfError::UnsupportedRubric("is hierarchical"));
                    }
                    0xc9..=0xcb => {
                        return Err(PdfError::UnsupportedRubric("uses arithmetic coding"));
                    }
                    START_OF_SCAN => break &file[at - 2..],
                    _ => {}
                }
                at += length;
            }
        }
    };
    let frame = found.ok_or(PdfError::DamagedRubric("it has no frame header"))?;
    // Entropy-coded data has no `FF D9`: its `FF` bytes are followed by `00`.
    if !rest.windows(2).any(|pair| pair == [0xff, END_OF_IMAGE]) {
        return Err(PdfError::DamagedRubric("it has no end of image"));
    }
    frame.check()
}

fn read(segment: &[u8]) -> Result<Frame, PdfError> {
    let [precision, h1, h2, w1, w2, components, ..] = *segment else {
        return Err(PdfError::DamagedRubric("a segment is cut short"));
    };
    if precision != 8 {
        return Err(PdfError::UnsupportedRubric("is not 8 bits"));
    }
    if segment.len() < 6 + 3 * usize::from(components) {
        return Err(PdfError::DamagedRubric("a segment is cut short"));
    }
    Ok(Frame {
        width: u16::from_be_bytes([w1, w2]),
        height: u16::from_be_bytes([h1, h2]),
        components,
    })
}

impl Frame {
    fn check(self) -> Result<Self, PdfError> {
        if self.width == 0 || self.height == 0 {
            return Err(PdfError::DamagedRubric("a side has no pixels"));
        }
        match self.components {
            1 | 3 => Ok(self),
            4 => Err(PdfError::CmykRubric),
            2 => Err(PdfError::UnsupportedRubric("has two components")),
            _ => Err(PdfError::DamagedRubric("it has no usable components")),
        }
    }
}
