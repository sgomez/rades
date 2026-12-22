//! The data of cross-reference and object streams (ISO 32000-1, sections 7.3.8 and 7.4).

#[cfg(test)]
mod tests;

use miniz_oxide::inflate::{TINFLStatus, decompress_to_vec_zlib_with_limit};

use super::PdfError;
use super::budget::Budget;
use super::object::{Dict, Object};
use super::parser::Parser;

/// The `length` bytes of data of the stream whose dictionary `parser` has just read.
pub(super) fn read<'a>(
    parser: &mut Parser<'a>,
    length: Option<&Object>,
) -> Result<&'a [u8], PdfError> {
    parser.skip_blanks_and_comments();
    parser.keyword("stream")?;
    if !parser.eat("\r\n") && !parser.eat("\n") {
        return Err(parser.expected("a line break after stream"));
    }
    let length = match length {
        None => return Err(PdfError::MissingEntry("/Length")),
        Some(Object::Int(length)) => usize::try_from(*length).ok(),
        Some(_) => None,
    };
    let data = length.and_then(|length| parser.take(length));
    let data = data.ok_or(PdfError::InvalidEntry("/Length"))?;
    parser.skip_blanks();
    parser.keyword("endstream")?;
    parser.skip_blanks_and_comments();
    parser.keyword("endobj")?;
    Ok(data)
}

/// Whether rades undoes every `/Filter`, which can be told before decrypting the data: a `/Crypt`
/// changes how that is done.
pub(super) fn check_filters(dict: &Dict) -> Result<(), PdfError> {
    let mut filters = one_or_more(dict.get("Filter")?).iter();
    filters.try_for_each(check_filter)
}

fn check_filter(filter: &Object) -> Result<(), PdfError> {
    match filter {
        Object::Name(name) if name == b"FlateDecode" => Ok(()),
        Object::Name(name) => {
            let name = String::from_utf8_lossy(name).into_owned();
            Err(PdfError::UnsupportedFilter(name))
        }
        _ => Err(PdfError::InvalidEntry("/Filter")),
    }
}

pub(super) fn decode(dict: &Dict, data: &[u8], budget: &Budget) -> Result<Vec<u8>, PdfError> {
    check_filters(dict)?;
    let mut data = data.to_vec();
    let filters = one_or_more(dict.get("Filter")?);
    let parms = one_or_more(dict.get("DecodeParms")?);
    for (i, filter) in filters.iter().enumerate() {
        data = undo(filter, parms.get(i).unwrap_or(&Object::Null), &data, budget)?;
    }
    Ok(data)
}

/// `data` with one filter undone.
pub(super) fn undo(
    filter: &Object,
    parms: &Object,
    data: &[u8],
    budget: &Budget,
) -> Result<Vec<u8>, PdfError> {
    check_filter(filter)?;
    let data = inflate(data, budget)?;
    match parms {
        Object::Null => Ok(data),
        Object::Dict(parms) => undo_predictor(data, parms),
        _ => Err(PdfError::InvalidEntry("/DecodeParms")),
    }
}

pub(super) fn one_or_more(value: Option<&Object>) -> &[Object] {
    match value {
        None => &[],
        Some(Object::Array(items)) => items,
        Some(item) => std::slice::from_ref(item),
    }
}

fn inflate(data: &[u8], budget: &Budget) -> Result<Vec<u8>, PdfError> {
    let (limit, exceeded) = budget.decompression();
    match decompress_to_vec_zlib_with_limit(data, limit) {
        Ok(plain) => {
            budget.decompressed(plain.len());
            Ok(plain)
        }
        Err(error) => {
            // Spent as read, so that a lock that hides the error cannot repeat it without end.
            budget.spend(error.output.len())?;
            Err(match error.status {
                TINFLStatus::HasMoreOutput => exceeded,
                _ => PdfError::DamagedStream("its compressed data"),
            })
        }
    }
}

fn undo_predictor(data: Vec<u8>, parms: &Dict) -> Result<Vec<u8>, PdfError> {
    let int = |entry: &'static str, default| match parms.get(&entry[1..])? {
        None => Ok(default),
        Some(Object::Int(value)) if *value > 0 => {
            usize::try_from(*value).map_err(|_| PdfError::InvalidEntry(entry))
        }
        Some(_) => Err(PdfError::InvalidEntry(entry)),
    };
    match int("/Predictor", 1)? {
        1 => return Ok(data),
        10..=15 => {}
        other => {
            let name = format!("FlateDecode with /Predictor {other}");
            return Err(PdfError::UnsupportedFilter(name));
        }
    }
    let bits = int("/BitsPerComponent", 8)?;
    if !matches!(bits, 1 | 2 | 4 | 8 | 16) {
        return Err(PdfError::InvalidEntry("/BitsPerComponent"));
    }
    let pixel = int("/Colors", 1)?
        .checked_mul(bits)
        .ok_or(PdfError::InvalidEntry("/Colors"))?;
    let row = int("/Columns", 1)?
        .checked_mul(pixel)
        .ok_or(PdfError::InvalidEntry("/Columns"))?;
    undo_png(&data, row.div_ceil(8), pixel.div_ceil(8))
}

/// Undoes the PNG filters (ISO/IEC 15948, clause 9) of rows of `row` bytes.
fn undo_png(data: &[u8], row: usize, pixel: usize) -> Result<Vec<u8>, PdfError> {
    const DAMAGED: PdfError = PdfError::DamagedStream("its png rows");
    let mut plain: Vec<u8> = Vec::with_capacity(data.len());
    for line in data.chunks(row + 1) {
        let (kind, line) = (line[0], &line[1..]);
        if line.len() != row {
            return Err(DAMAGED);
        }
        for (i, byte) in line.iter().enumerate() {
            let before = |distance: usize| {
                let at = plain.len().checked_sub(distance);
                at.map_or(0, |at| plain[at])
            };
            let left = if i < pixel { 0 } else { before(pixel) };
            let up = before(row);
            let corner = if i < pixel { 0 } else { before(row + pixel) };
            let predicted = match kind {
                0 => 0,
                1 => left,
                2 => up,
                3 => left.midpoint(up),
                4 => paeth(left, up, corner),
                _ => return Err(DAMAGED),
            };
            plain.push(byte.wrapping_add(predicted));
        }
    }
    Ok(plain)
}

fn paeth(left: u8, up: u8, corner: u8) -> u8 {
    let [a, b, c] = [left, up, corner].map(i16::from);
    let distance = |value: i16| (a + b - c - value).abs();
    if distance(a) <= distance(b) && distance(a) <= distance(c) {
        left
    } else if distance(b) <= distance(c) {
        up
    } else {
        corner
    }
}
