//! Decoding of cross-reference and object streams (ISO 32000-1, sections 7.4 and 7.5).

use super::{Dict, Object, PdfError};

/// The decompressed size allowed for one stream.
pub(crate) const MAX_STREAM: usize = 64 << 20;

pub(crate) fn decode(dict: &Dict, data: &[u8]) -> Result<Vec<u8>, PdfError> {
    let filter = match dict.get("Filter") {
        None => return Ok(data.to_vec()),
        Some(Object::Array(filters)) => match filters.as_slice() {
            [] => return Ok(data.to_vec()),
            [only] => only,
            _ => return Err(PdfError::UnsupportedFilter("chain".to_owned())),
        },
        Some(filter) => filter,
    };
    let name = filter.as_name().ok_or(PdfError::Missing("/Filter"))?;
    if name != b"FlateDecode" {
        let name = String::from_utf8_lossy(name).into_owned();
        return Err(PdfError::UnsupportedFilter(name));
    }
    let plain = miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(data, MAX_STREAM).map_err(
        |error| match error.status {
            miniz_oxide::inflate::TINFLStatus::HasMoreOutput => {
                PdfError::Limit("decompressed stream size")
            }
            status => PdfError::BadStream(format!("{status:?}")),
        },
    )?;
    let parms = match dict.get("DecodeParms") {
        Some(Object::Array(items)) => items.first().and_then(Object::as_dict),
        Some(parms) => parms.as_dict(),
        None => None,
    };
    let Some(parms) = parms else {
        return Ok(plain);
    };
    let int = |key, default| {
        let n = parms.get(key).and_then(Object::as_int).unwrap_or(default);
        usize::try_from(n).map_err(|_| PdfError::Missing("/DecodeParms"))
    };
    match int("Predictor", 1)? {
        1 => Ok(plain),
        10..=15 => {
            let bits = int("Colors", 1)?
                .checked_mul(int("BitsPerComponent", 8)?)
                .ok_or(PdfError::Missing("/DecodeParms"))?;
            let row = bits
                .checked_mul(int("Columns", 1)?)
                .ok_or(PdfError::Missing("/DecodeParms"))?
                .div_ceil(8);
            unpredict(&plain, row, bits.div_ceil(8).max(1))
        }
        n => Err(PdfError::UnsupportedFilter(format!("predictor {n}"))),
    }
}

/// Undoes the PNG predictors.
fn unpredict(data: &[u8], row: usize, pixel: usize) -> Result<Vec<u8>, PdfError> {
    if row == 0 || row > MAX_STREAM {
        return Err(PdfError::Missing("/DecodeParms"));
    }
    let mut out: Vec<u8> = Vec::with_capacity(data.len());
    let mut above = vec![0; row];
    for line in data.chunks(row + 1) {
        let mut current = line[1..].to_vec();
        current.resize(row, 0);
        for i in 0..row {
            let left = if i < pixel { 0 } else { current[i - pixel] };
            let corner = if i < pixel { 0 } else { above[i - pixel] };
            let up = above[i];
            let predicted = match line[0] {
                0 => 0,
                1 => left,
                2 => up,
                3 => left.midpoint(up),
                4 => paeth(left, up, corner),
                n => return Err(PdfError::BadStream(format!("png row type {n}"))),
            };
            current[i] = current[i].wrapping_add(predicted);
        }
        out.extend(&current);
        above = current;
    }
    Ok(out)
}

fn paeth(left: u8, up: u8, corner: u8) -> u8 {
    let estimate = i16::from(left) + i16::from(up) - i16::from(corner);
    let distance = |b: u8| (estimate - i16::from(b)).abs();
    if distance(left) <= distance(up) && distance(left) <= distance(corner) {
        left
    } else if distance(up) <= distance(corner) {
        up
    } else {
        corner
    }
}
