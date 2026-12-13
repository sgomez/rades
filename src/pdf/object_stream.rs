//! Object streams (ISO 32000-1, section 7.5.7).

use super::PdfError;
use super::object::Object;
use super::parser::Parser;

/// The decoded content of an object stream.
pub(super) struct ObjectStream {
    /// Its object number.
    number: u32,
    plain: Vec<u8>,
    /// The number of each object and where it starts.
    objects: Vec<(u32, usize)>,
}

impl ObjectStream {
    pub(super) fn new(
        number: u32,
        plain: Vec<u8>,
        count: usize,
        first: usize,
    ) -> Result<Self, PdfError> {
        let mut parser = Parser::new(&plain, 0);
        let mut objects = Vec::new();
        for _ in 0..count {
            let mut next = || {
                parser.skip_blanks_and_comments();
                parser.unsigned().map_err(|error| inside(number, error))
            };
            let (object, offset) = (next()?, next()?);
            let start = usize::try_from(offset).ok();
            let start = start.and_then(|offset| first.checked_add(offset));
            let (Ok(object), Some(start)) = (u32::try_from(object), start) else {
                return Err(PdfError::InvalidEntry("object stream"));
            };
            objects.push((object, start));
        }
        Ok(Self {
            number,
            plain,
            objects,
        })
    }

    /// The object `number`, which must be the one at `index`, and the bytes read for it, also on
    /// an error.
    pub(super) fn object(&self, number: u32, index: usize) -> (Result<Object, PdfError>, usize) {
        let start = match self.objects.get(index) {
            Some(&(found, start)) if found == number => start,
            _ => return (Err(PdfError::MisplacedObject { object: number }), 0),
        };
        let mut parser = Parser::new(&self.plain, start);
        let object = parser.object();
        let object = object.map_err(|error| inside(self.number, error));
        (object, parser.scanned(start))
    }
}

/// `error` with its offset told to be one of the stream, not of the file.
fn inside(stream: u32, error: PdfError) -> PdfError {
    match error {
        PdfError::Syntax { offset, expected } => PdfError::StreamSyntax {
            stream,
            offset,
            expected,
        },
        error => error,
    }
}
