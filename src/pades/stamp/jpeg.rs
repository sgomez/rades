//! The facts of a JPEG that a PDF needs to embed it as it is (ISO 32000-1, section 7.4.8).

use crate::pdf::{Dict, Object, PdfError};

pub(super) struct Jpeg {
    pub(super) width: u16,
    pub(super) height: u16,
    components: u8,
    /// Adobe programs write CMYK inverted.
    adobe: bool,
}

impl Jpeg {
    pub(super) fn read(bytes: &[u8]) -> Result<Self, PdfError> {
        let damaged = PdfError::UnsupportedImage("it is not a whole jpeg");
        let mut rest = bytes.strip_prefix(b"\xff\xd8").ok_or(damaged.clone())?;
        let mut adobe = false;
        loop {
            let &[0xff, marker, ref after @ ..] = rest else {
                return Err(damaged);
            };
            // A marker may have any number of 0xff before it.
            if marker == 0xff {
                rest = &rest[1..];
                continue;
            }
            let &[high, low, ..] = after else {
                return Err(damaged);
            };
            let length = usize::from(u16::from_be_bytes([high, low]));
            let (segment, next) = after.split_at_checked(length).ok_or(damaged.clone())?;
            match marker {
                0xc0..=0xc2 => return Self::frame(segment, adobe).ok_or(damaged),
                0xc3 | 0xc5..=0xc7 | 0xc9..=0xcb | 0xcd..=0xcf => {
                    return Err(PdfError::UnsupportedImage("a kind of jpeg that pdf lacks"));
                }
                0xee => adobe |= segment.get(2..7) == Some(b"Adobe"),
                _ => {}
            }
            rest = next;
        }
    }

    fn frame(segment: &[u8], adobe: bool) -> Option<Self> {
        let &[_, _, 8, h1, h2, w1, w2, components @ (1 | 3 | 4), ..] = segment else {
            return None;
        };
        let (width, height) = (u16::from_be_bytes([w1, w2]), u16::from_be_bytes([h1, h2]));
        (width > 0 && height > 0).then_some(Self {
            width,
            height,
            components,
            adobe,
        })
    }

    pub(super) fn image(&self, bytes: &[u8]) -> Object {
        let space = match self.components {
            1 => "DeviceGray",
            3 => "DeviceRGB",
            _ => "DeviceCMYK",
        };
        let mut dict = Dict::default()
            .with("Type", Object::name("XObject"))
            .with("Subtype", Object::name("Image"))
            .with("Width", Object::Int(self.width.into()))
            .with("Height", Object::Int(self.height.into()))
            .with("ColorSpace", Object::name(space))
            .with("BitsPerComponent", Object::Int(8))
            .with("Filter", Object::name("DCTDecode"));
        if self.components == 4 && self.adobe {
            let inverted = [1, 0, 1, 0, 1, 0, 1, 0].map(Object::Int);
            dict.set("Decode", Object::Array(inverted.to_vec()));
        }
        Object::Stream(dict, bytes.to_vec())
    }
}
