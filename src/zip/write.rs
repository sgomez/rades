//! Writing a whole archive: entries read are copied byte for byte, new ones written with sizes in
//! the local header, the UTF-8 flag, no data descriptors, no extra fields but ZIP64 and no
//! comments.

use der::DateTime;
use miniz_oxide::deflate::compress_to_vec;

use super::crc::crc32;
use super::read::{CENTRAL, END, END64, LOCAL, LOCATOR, MAX16, MAX32, UTF8, ZIP64};
use super::{Method, Raw, ZipError};

const DEFLATE_LEVEL: u8 = 6;
const STORED_VERSION: u16 = 10;
const DEFLATE_VERSION: u16 = 20;
const ZIP64_VERSION: u16 = 45;

/// An MS-DOS date and time, as a header carries it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DosTime {
    time: u16,
    date: u16,
}

impl From<DateTime> for DosTime {
    /// Clamped to 1980 to 2107, the years a header holds.
    fn from(t: DateTime) -> Self {
        if t.year() < 1980 {
            return Self {
                time: 0,
                date: 1 << 5 | 1,
            };
        }
        let year = (t.year() - 1980).min(127);
        Self {
            time: u16::from(t.hour()) << 11
                | u16::from(t.minutes()) << 5
                | u16::from(t.seconds() / 2),
            date: year << 9 | u16::from(t.month()) << 5 | u16::from(t.day()),
        }
    }
}

/// An entry to write.
#[derive(Debug, Clone, Copy)]
pub(crate) enum NewEntry<'a> {
    Made {
        name: &'a str,
        content: &'a [u8],
        method: Method,
    },
    /// An entry read, copied as it was.
    Copied { name: &'a str, raw: &'a Raw },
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

/// `value` as a 32-bit field, or `None` if it needs ZIP64.
fn narrow(value: u64) -> Option<u32> {
    u32::try_from(value).ok().filter(|&v| v != MAX32)
}

fn zip64_field(values: &[u64]) -> Vec<u8> {
    if values.is_empty() {
        return Vec::new();
    }
    let mut extra = Vec::new();
    u16_le(&mut extra, ZIP64);
    #[allow(clippy::cast_possible_truncation, reason = "three values at most")]
    u16_le(&mut extra, (values.len() * 8) as u16);
    for &value in values {
        u64_le(&mut extra, value);
    }
    extra
}

/// Copies the local bytes of `raw` at the end of `out`, and returns its central record with the
/// new offset.
fn copied(out: &mut Vec<u8>, name: &str, raw: &Raw) -> Result<Vec<u8>, ZipError> {
    let offset = out.len() as u64;
    let mut central = raw.central.clone();
    if let Some(at) = raw.zip64_offset {
        central[at..at + 8].copy_from_slice(&offset.to_le_bytes());
    } else {
        let narrow = narrow(offset).ok_or_else(|| ZipError::OffsetTooLarge {
            name: name.to_owned(),
        })?;
        central[42..46].copy_from_slice(&narrow.to_le_bytes());
    }
    out.extend(&raw.local);
    Ok(central)
}

/// Writes the local header and data of a new entry at the end of `out`, and returns its central
/// record.
fn made(
    out: &mut Vec<u8>,
    name: &str,
    content: &[u8],
    method: Method,
    time: DosTime,
) -> Result<Vec<u8>, ZipError> {
    let data = match method {
        Method::Stored => content.to_vec(),
        Method::Deflate => compress_to_vec(content, DEFLATE_LEVEL),
    };
    let (local, central) = Headers {
        name,
        method,
        time,
        crc: crc32(content),
        size: content.len() as u64,
        compressed: data.len() as u64,
        offset: out.len() as u64,
    }
    .records()?;
    out.extend(local);
    out.extend(data);
    Ok(central)
}

/// What the headers of a new entry carry, its data aside.
#[derive(Debug, Clone, Copy)]
pub(super) struct Headers<'a> {
    pub(super) name: &'a str,
    pub(super) method: Method,
    pub(super) time: DosTime,
    pub(super) crc: u32,
    pub(super) size: u64,
    pub(super) compressed: u64,
    /// Where the local header starts.
    pub(super) offset: u64,
}

impl Headers<'_> {
    /// Its local header and central record.
    pub(super) fn records(self) -> Result<(Vec<u8>, Vec<u8>), ZipError> {
        let Self {
            name,
            method,
            time,
            crc,
            size,
            compressed,
            offset,
        } = self;
        let name_len = u16::try_from(name.len())
            .ok()
            .filter(|&l| l != MAX16)
            .ok_or_else(|| ZipError::NameTooLong {
                name: name.to_owned(),
            })?;
        let name = name.as_bytes();
        let method = match method {
            Method::Stored => 0,
            Method::Deflate => 8,
        };
        let large = narrow(size).is_none() || narrow(compressed).is_none();
        let version = if large || narrow(offset).is_none() {
            ZIP64_VERSION
        } else if method == 8 {
            DEFLATE_VERSION
        } else {
            STORED_VERSION
        };
        let common = |out: &mut Vec<u8>| {
            u16_le(out, version);
            u16_le(out, UTF8);
            u16_le(out, method);
            u16_le(out, time.time);
            u16_le(out, time.date);
            u32_le(out, crc);
        };
        let local_extra = if large {
            zip64_field(&[size, compressed])
        } else {
            Vec::new()
        };
        let mut local = Vec::new();
        u32_le(&mut local, LOCAL);
        common(&mut local);
        u32_le(
            &mut local,
            narrow(compressed).filter(|_| !large).unwrap_or(MAX32),
        );
        u32_le(&mut local, narrow(size).filter(|_| !large).unwrap_or(MAX32));
        u16_le(&mut local, name_len);
        #[allow(clippy::cast_possible_truncation, reason = "20 bytes at most")]
        u16_le(&mut local, local_extra.len() as u16);
        local.extend(name);
        local.extend(&local_extra);

        let wide: Vec<u64> = [size, compressed, offset]
            .into_iter()
            .filter(|&v| narrow(v).is_none())
            .collect();
        let central_extra = zip64_field(&wide);
        let mut central = Vec::new();
        u32_le(&mut central, CENTRAL);
        u16_le(&mut central, version);
        common(&mut central);
        u32_le(&mut central, narrow(compressed).unwrap_or(MAX32));
        u32_le(&mut central, narrow(size).unwrap_or(MAX32));
        u16_le(&mut central, name_len);
        #[allow(clippy::cast_possible_truncation, reason = "28 bytes at most")]
        u16_le(&mut central, central_extra.len() as u16);
        // Comment length, disk, internal and external attributes.
        central.extend([0; 10]);
        u32_le(&mut central, narrow(offset).unwrap_or(MAX32));
        central.extend(name);
        central.extend(&central_extra);
        Ok((local, central))
    }
}

/// The whole archive of `entries`, in this order, the new ones dated `time`, ending with
/// `comment`; ZIP64 only where a value does not fit its field.
///
/// # Errors
/// - [`ZipError::NameTooLong`] for a new name past what a header holds.
/// - [`ZipError::OffsetTooLarge`] for an entry copied past what its record addresses.
pub(crate) fn write(
    entries: &[NewEntry],
    comment: &[u8],
    time: DosTime,
) -> Result<Vec<u8>, ZipError> {
    let mut out = Vec::new();
    let mut directory = Vec::new();
    for &entry in entries {
        directory.extend(match entry {
            NewEntry::Made {
                name,
                content,
                method,
            } => made(&mut out, name, content, method, time)?,
            NewEntry::Copied { name, raw } => copied(&mut out, name, raw)?,
        });
    }
    let start = out.len() as u64;
    let size = directory.len() as u64;
    out.extend(directory);
    out.extend(end(entries.len() as u64, start, size, comment));
    Ok(out)
}

/// The records after a central directory of `count` entries and `size` bytes at `start`; ZIP64
/// only where a value does not fit its field.
pub(super) fn end(count: u64, start: u64, size: u64, comment: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let count16 = u16::try_from(count).ok().filter(|&c| c != MAX16);
    if count16.is_none() || narrow(start).is_none() || narrow(size).is_none() {
        u32_le(&mut out, END64);
        u64_le(&mut out, 44);
        u16_le(&mut out, ZIP64_VERSION);
        u16_le(&mut out, ZIP64_VERSION);
        u32_le(&mut out, 0);
        u32_le(&mut out, 0);
        u64_le(&mut out, count);
        u64_le(&mut out, count);
        u64_le(&mut out, size);
        u64_le(&mut out, start);
        u32_le(&mut out, LOCATOR);
        u32_le(&mut out, 0);
        u64_le(&mut out, start + size);
        u32_le(&mut out, 1);
    }
    u32_le(&mut out, END);
    u32_le(&mut out, 0);
    u16_le(&mut out, count16.unwrap_or(MAX16));
    u16_le(&mut out, count16.unwrap_or(MAX16));
    u32_le(&mut out, narrow(size).unwrap_or(MAX32));
    u32_le(&mut out, narrow(start).unwrap_or(MAX32));
    #[allow(
        clippy::cast_possible_truncation,
        reason = "a comment read fits its field"
    )]
    u16_le(&mut out, comment.len() as u16);
    out.extend(comment);
    out
}
