//! Writing a whole archive: entries read are copied, new ones made with sizes up front.

use miniz_oxide::deflate::compress_to_vec;

use super::crc::crc32;
use super::read::{CENTRAL, END, END64, LOCAL, LOCATOR, MAX16, MAX32, ZIP64};
use super::{Entry, Method, ZipError};

const UTF8: u16 = 1 << 11;
const DEFLATE_LEVEL: u8 = 6;

/// An MS-DOS date and time, as the headers of new entries carry it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DosTime {
    pub(crate) time: u16,
    pub(crate) date: u16,
}

impl DosTime {
    /// 1980-01-01 00:00, the earliest a header holds.
    pub(crate) const EPOCH: Self = Self {
        time: 0,
        date: 1 << 5 | 1,
    };

    /// From a UTC `YYYY-MM-DDTHH:MM:SSZ`; before 1980 is 1980-01-01.
    pub(crate) fn from_xml(text: &str) -> Self {
        let number = |range: std::ops::Range<usize>| -> u16 {
            text.get(range).and_then(|t| t.parse().ok()).unwrap_or(0)
        };
        let year = number(0..4);
        if year < 1980 {
            return Self::EPOCH;
        }
        Self {
            time: number(11..13) << 11 | number(14..16) << 5 | (number(17..19) / 2),
            date: (year - 1980).min(127) << 9 | number(5..7) << 5 | number(8..10),
        }
    }
}

fn u16_le(out: &mut Vec<u8>, value: u16) {
    out.extend(value.to_le_bytes());
}

fn u32_le(out: &mut Vec<u8>, value: u32) {
    out.extend(value.to_le_bytes());
}

fn u64_le(out: &mut Vec<u8>, value: u64) {
    out.extend(value.to_le_bytes());
}

/// `value` as a 32-bit field, or the ZIP64 marker.
fn narrow(value: u64) -> u32 {
    u32::try_from(value)
        .ok()
        .filter(|&v| v != MAX32)
        .unwrap_or(MAX32)
}

fn zip64_field(values: &[u64]) -> Vec<u8> {
    if values.is_empty() {
        return Vec::new();
    }
    let mut extra = Vec::new();
    u16_le(&mut extra, ZIP64);
    u16_le(
        &mut extra,
        u16::try_from(values.len() * 8).expect("three at most"),
    );
    for &value in values {
        u64_le(&mut extra, value);
    }
    extra
}

/// The central record of a copied entry, its local header now at `offset`.
fn moved(entry: &Entry, offset: u64) -> Result<Vec<u8>, ZipError> {
    let raw = entry.raw.as_ref().expect("a copied entry");
    let mut central = raw.central.clone();
    if let Some(at) = raw.zip64_offset {
        central[at..at + 8].copy_from_slice(&offset.to_le_bytes());
    } else {
        let narrow = u32::try_from(offset)
            .ok()
            .filter(|&o| o != MAX32)
            .ok_or(ZipError::TooLarge)?;
        central[42..46].copy_from_slice(&narrow.to_le_bytes());
    }
    Ok(central)
}

/// Writes a new entry's local header and data, and returns its central record.
fn made(out: &mut Vec<u8>, entry: &Entry, time: DosTime) -> Vec<u8> {
    let time = entry.time.unwrap_or(time);
    let offset = out.len() as u64;
    let (method, data) = match entry.method {
        Method::Stored => (0, entry.content.clone()),
        Method::Deflate => (8, compress_to_vec(&entry.content, DEFLATE_LEVEL)),
    };
    let crc = crc32(&entry.content);
    let (size, compressed) = (entry.content.len() as u64, data.len() as u64);
    let large = narrow(size) == MAX32 || narrow(compressed) == MAX32;
    let version = if large || narrow(offset) == MAX32 {
        45
    } else if method == 8 {
        20
    } else {
        10
    };
    let name = entry.name.as_bytes();
    let name_len = u16::try_from(name.len()).unwrap_or(MAX16);
    let local_extra = if large {
        zip64_field(&[size, compressed])
    } else {
        Vec::new()
    };
    let header = |out: &mut Vec<u8>, extra_len: usize| {
        u16_le(out, version);
        u16_le(out, UTF8);
        u16_le(out, method);
        u16_le(out, time.time);
        u16_le(out, time.date);
        u32_le(out, crc);
        u32_le(out, if large { MAX32 } else { narrow(compressed) });
        u32_le(out, if large { MAX32 } else { narrow(size) });
        u16_le(out, name_len);
        u16_le(out, u16::try_from(extra_len).expect("short"));
    };
    u32_le(out, LOCAL);
    header(out, local_extra.len());
    out.extend(name);
    out.extend(&local_extra);
    out.extend(&data);

    let wide: Vec<u64> = [size, compressed, offset]
        .into_iter()
        .filter(|&v| narrow(v) == MAX32)
        .collect();
    let central_extra = zip64_field(&wide);
    let mut central = Vec::new();
    u32_le(&mut central, CENTRAL);
    u16_le(&mut central, version);
    u16_le(&mut central, version);
    u16_le(&mut central, UTF8);
    u16_le(&mut central, method);
    u16_le(&mut central, time.time);
    u16_le(&mut central, time.date);
    u32_le(&mut central, crc);
    u32_le(&mut central, narrow(compressed));
    u32_le(&mut central, narrow(size));
    u16_le(&mut central, name_len);
    u16_le(
        &mut central,
        u16::try_from(central_extra.len()).expect("short"),
    );
    central.extend([0; 6]);
    u32_le(&mut central, 0);
    u32_le(&mut central, narrow(offset));
    central.extend(name);
    central.extend(&central_extra);
    central
}

/// The whole archive with `entries` in order, new ones without a time dated `time`.
///
/// # Errors
/// [`ZipError::TooLarge`] if a copied entry would move past what its record addresses.
pub(crate) fn write(entries: &[Entry], time: DosTime) -> Result<Vec<u8>, ZipError> {
    let mut out = Vec::new();
    let mut directory = Vec::new();
    for entry in entries {
        if let Some(raw) = &entry.raw {
            let offset = out.len() as u64;
            out.extend(&raw.local);
            directory.extend(moved(entry, offset)?);
        } else {
            directory.extend(made(&mut out, entry, time));
        }
    }
    let start = out.len() as u64;
    let size = directory.len() as u64;
    let count = entries.len() as u64;
    out.extend(directory);
    let narrow_count = u16::try_from(count).ok().filter(|&c| c != MAX16);
    if narrow_count.is_none() || narrow(start) == MAX32 || narrow(size) == MAX32 {
        let record = out.len() as u64;
        u32_le(&mut out, END64);
        u64_le(&mut out, 44);
        u16_le(&mut out, 45);
        u16_le(&mut out, 45);
        u32_le(&mut out, 0);
        u32_le(&mut out, 0);
        u64_le(&mut out, count);
        u64_le(&mut out, count);
        u64_le(&mut out, size);
        u64_le(&mut out, start);
        u32_le(&mut out, LOCATOR);
        u32_le(&mut out, 0);
        u64_le(&mut out, record);
        u32_le(&mut out, 1);
    }
    u32_le(&mut out, END);
    u32_le(&mut out, 0);
    u16_le(&mut out, narrow_count.unwrap_or(MAX16));
    u16_le(&mut out, narrow_count.unwrap_or(MAX16));
    u32_le(&mut out, narrow(size));
    u32_le(&mut out, narrow(start));
    u16_le(&mut out, 0);
    Ok(out)
}
