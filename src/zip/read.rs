//! Reading through the central directory, every byte of the file accounted for.

use std::collections::HashSet;

use miniz_oxide::inflate::decompress_to_vec_with_limit;

use super::crc::crc32;
use super::{Entry, MAX_ENTRIES, MAX_RATIO, Method, RATIO_FLOOR, Raw, ZipError, cp437};

pub(super) const LOCAL: u32 = 0x0403_4b50;
pub(super) const CENTRAL: u32 = 0x0201_4b50;
pub(super) const END: u32 = 0x0605_4b50;
pub(super) const END64: u32 = 0x0606_4b50;
pub(super) const LOCATOR: u32 = 0x0706_4b50;
const DESCRIPTOR: u32 = 0x0807_4b50;
pub(super) const ZIP64: u16 = 0x0001;
pub(super) const MAX16: u16 = 0xFFFF;
pub(super) const MAX32: u32 = 0xFFFF_FFFF;
const UTF8: u16 = 1 << 11;
const ENCRYPTED: u16 = 1 | 1 << 6 | 1 << 13;
const DATA_DESCRIPTOR: u16 = 1 << 3;

struct Bytes<'a>(&'a [u8]);

impl Bytes<'_> {
    fn slice(&self, at: u64, len: u64) -> Result<&[u8], ZipError> {
        let truncated = ZipError::Truncated { offset: at };
        let start = usize::try_from(at).map_err(|_| truncated.clone())?;
        let len = usize::try_from(len).map_err(|_| truncated.clone())?;
        self.0
            .get(start..start.checked_add(len).ok_or(truncated.clone())?)
            .ok_or(truncated)
    }

    fn u16(&self, at: u64) -> Result<u16, ZipError> {
        Ok(u16::from_le_bytes(
            self.slice(at, 2)?.try_into().expect("2"),
        ))
    }

    fn u32(&self, at: u64) -> Result<u32, ZipError> {
        Ok(u32::from_le_bytes(
            self.slice(at, 4)?.try_into().expect("4"),
        ))
    }

    fn u64(&self, at: u64) -> Result<u64, ZipError> {
        Ok(u64::from_le_bytes(
            self.slice(at, 8)?.try_into().expect("8"),
        ))
    }
}

/// Where the central directory is and what ends the file.
struct Directory {
    start: u64,
    end: u64,
    count: u64,
    /// Past the end record and the archive comment.
    tail_end: u64,
    disks: bool,
}

fn directory(bytes: &Bytes) -> Result<Directory, ZipError> {
    let len = bytes.0.len() as u64;
    if len < 22 {
        return Err(ZipError::NoEndRecord);
    }
    let lowest = len.saturating_sub(22 + u64::from(MAX16));
    for at in (lowest..=len - 22).rev() {
        if bytes.u32(at)? != END {
            continue;
        }
        let tail_end = at + 22 + u64::from(bytes.u16(at + 20)?);
        let mut disks = bytes.u16(at + 4)? != 0 || bytes.u16(at + 6)? != 0;
        let (mut start, mut size, mut count) = (
            u64::from(bytes.u32(at + 16)?),
            u64::from(bytes.u32(at + 12)?),
            u64::from(bytes.u16(at + 10)?),
        );
        let mut ends = at;
        if at >= 20 && bytes.u32(at - 20)? == LOCATOR {
            let record = bytes.u64(at - 12)?;
            if bytes.u32(record).ok() != Some(END64)
                || record.checked_add(12 + bytes.u64(record + 4)?) != Some(at - 20)
            {
                continue;
            }
            disks |= bytes.u32(at - 16)? != 0 || bytes.u32(at - 4)? != 1;
            disks |= bytes.u32(record + 16)? != 0 || bytes.u32(record + 20)? != 0;
            count = bytes.u64(record + 32)?;
            size = bytes.u64(record + 40)?;
            start = bytes.u64(record + 48)?;
            ends = record;
        }
        if start.checked_add(size) == Some(ends) {
            return Ok(Directory {
                start,
                end: ends,
                count,
                tail_end,
                disks,
            });
        }
    }
    Err(ZipError::NoEndRecord)
}

/// What a central record says of its entry.
struct Record {
    name_bytes: Vec<u8>,
    name: String,
    flags: u16,
    method: u16,
    crc: u32,
    compressed: u64,
    size: u64,
    offset: u64,
    zip64_sizes: bool,
    raw: Vec<u8>,
    zip64_offset: Option<usize>,
}

fn record(bytes: &Bytes, at: u64) -> Result<(Record, u64), ZipError> {
    if bytes.u32(at)? != CENTRAL {
        return Err(ZipError::Truncated { offset: at });
    }
    let name_len = usize::from(bytes.u16(at + 28)?);
    let extra_len = usize::from(bytes.u16(at + 30)?);
    let comment_len = u64::from(bytes.u16(at + 32)?);
    let len = 46 + name_len as u64 + extra_len as u64 + comment_len;
    let raw = bytes.slice(at, len)?.to_vec();
    let flags = bytes.u16(at + 8)?;
    let name_bytes = raw[46..46 + name_len].to_vec();
    let name = if flags & UTF8 == 0 {
        cp437::decode(&name_bytes)
    } else {
        String::from_utf8(name_bytes.clone()).map_err(|_| ZipError::InvalidName)?
    };
    let mut size = u64::from(bytes.u32(at + 24)?);
    let mut compressed = u64::from(bytes.u32(at + 20)?);
    let mut offset = u64::from(bytes.u32(at + 42)?);
    let mut disk = u32::from(bytes.u16(at + 34)?);
    let mut zip64_offset = None;
    let mut zip64_sizes = false;
    let extra = &raw[46 + name_len..][..extra_len];
    if let Some((from, data)) = field(extra, ZIP64) {
        let base = 46 + name_len + from;
        let mut used = 0;
        let mut take = |value: &mut u64| {
            let at = used * 8;
            let found = data.get(at..at + 8)?;
            *value = u64::from_le_bytes(found.try_into().expect("8"));
            used += 1;
            Some(base + at)
        };
        if size == u64::from(MAX32) {
            take(&mut size);
            zip64_sizes = true;
        }
        if compressed == u64::from(MAX32) {
            take(&mut compressed);
            zip64_sizes = true;
        }
        if offset == u64::from(MAX32) {
            zip64_offset = take(&mut offset);
        }
        if disk == u32::from(MAX16) {
            if let Some(found) = data.get(used * 8..used * 8 + 4) {
                disk = u32::from_le_bytes(found.try_into().expect("4"));
            }
        }
    }
    if disk != 0 {
        return Err(ZipError::SeveralDisks);
    }
    Ok((
        Record {
            name_bytes,
            name,
            flags,
            method: bytes.u16(at + 10)?,
            crc: bytes.u32(at + 16)?,
            compressed,
            size,
            offset,
            zip64_sizes,
            raw,
            zip64_offset,
        },
        at + len,
    ))
}

/// The data of the extra field `id` and where it starts in `extra`.
pub(super) fn field(extra: &[u8], id: u16) -> Option<(usize, &[u8])> {
    let mut at = 0;
    while at + 4 <= extra.len() {
        let tag = u16::from_le_bytes([extra[at], extra[at + 1]]);
        let len = usize::from(u16::from_le_bytes([extra[at + 2], extra[at + 3]]));
        let data = extra.get(at + 4..at + 4 + len)?;
        if tag == id {
            return Some((at + 4, data));
        }
        at += 4 + len;
    }
    None
}

fn escapes(name: &str) -> bool {
    name.starts_with(['/', '\\'])
        || name.as_bytes().get(1) == Some(&b':')
        || name.split(['/', '\\']).any(|segment| segment == "..")
}

/// The entry at `record`, its local bytes checked against it, and where its bytes end.
fn entry(bytes: &Bytes, record: Record) -> Result<(Entry, u64), ZipError> {
    let name = record.name.clone();
    let mismatch = || ZipError::HeaderMismatch { name: name.clone() };
    if record.flags & ENCRYPTED != 0 {
        return Err(ZipError::Encrypted { name });
    }
    let method = match record.method {
        0 => Method::Stored,
        8 => Method::Deflate,
        method => return Err(ZipError::UnsupportedMethod { name, method }),
    };
    let at = record.offset;
    if bytes.u32(at)? != LOCAL {
        return Err(mismatch());
    }
    let flags = bytes.u16(at + 6)?;
    let name_len = u64::from(bytes.u16(at + 26)?);
    let extra_len = u64::from(bytes.u16(at + 28)?);
    let extra = bytes.slice(at + 30 + name_len, extra_len)?;
    if bytes.slice(at + 30, name_len)? != record.name_bytes
        || bytes.u16(at + 8)? != record.method
        || flags & DATA_DESCRIPTOR != record.flags & DATA_DESCRIPTOR
    {
        return Err(mismatch());
    }
    let mut size = u64::from(bytes.u32(at + 22)?);
    let mut compressed = u64::from(bytes.u32(at + 18)?);
    let local_zip64 = field(extra, ZIP64);
    if let Some((_, data)) = local_zip64 {
        if size == u64::from(MAX32) && data.len() >= 16 {
            size = u64::from_le_bytes(data[..8].try_into().expect("8"));
            compressed = u64::from_le_bytes(data[8..16].try_into().expect("8"));
        }
    }
    let crc = bytes.u32(at + 14)?;
    let described = flags & DATA_DESCRIPTOR != 0;
    // With a descriptor, some writers zero only some of these fields.
    let agrees = |local: u64, central: u64| local == central || described && local == 0;
    let agree = agrees(crc.into(), record.crc.into())
        && agrees(size, record.size)
        && agrees(compressed, record.compressed);
    if !agree {
        return Err(mismatch());
    }
    let data_at = at + 30 + name_len + extra_len;
    let data = bytes.slice(data_at, record.compressed)?;
    let mut end = data_at + record.compressed;
    if described {
        if bytes.u32(end).ok() == Some(DESCRIPTOR) {
            end += 4;
        }
        let wide = record.zip64_sizes || local_zip64.is_some();
        let (found, after) = if wide {
            (
                (bytes.u32(end)?, bytes.u64(end + 12)?, bytes.u64(end + 4)?),
                end + 20,
            )
        } else {
            (
                (
                    bytes.u32(end)?,
                    u64::from(bytes.u32(end + 8)?),
                    u64::from(bytes.u32(end + 4)?),
                ),
                end + 12,
            )
        };
        if found != (record.crc, record.size, record.compressed) {
            return Err(mismatch());
        }
        end = after;
    }
    let content = content(&name, method, data, record.size)?;
    if crc32(&content) != record.crc {
        return Err(ZipError::BadCrc { name });
    }
    let local = bytes.slice(at, end - at)?.to_vec();
    Ok((
        Entry {
            name,
            utf8: record.flags & UTF8 != 0,
            method,
            content,
            local_extra: extra_len != 0,
            time: None,
            raw: Some(Raw {
                local,
                central: record.raw,
                zip64_offset: record.zip64_offset,
                offset: at,
            }),
        },
        end,
    ))
}

fn content(name: &str, method: Method, data: &[u8], size: u64) -> Result<Vec<u8>, ZipError> {
    let bad = || ZipError::BadData {
        name: name.to_owned(),
    };
    match method {
        Method::Stored if data.len() as u64 == size => Ok(data.to_vec()),
        Method::Stored => Err(bad()),
        Method::Deflate => {
            if size > RATIO_FLOOR && size / MAX_RATIO > data.len() as u64 {
                return Err(ZipError::CompressionRatio {
                    name: name.to_owned(),
                });
            }
            let limit = usize::try_from(size).map_err(|_| bad())?;
            let inflated = decompress_to_vec_with_limit(data, limit).map_err(|_| bad())?;
            if inflated.len() == limit {
                Ok(inflated)
            } else {
                Err(bad())
            }
        }
    }
}

/// The entries of a whole archive, in central directory order.
///
/// # Errors
/// A [`ZipError`] for anything rades does not read or that is not a sound archive.
pub(crate) fn read(file: &[u8]) -> Result<Vec<Entry>, ZipError> {
    let bytes = Bytes(file);
    let directory = directory(&bytes)?;
    if directory.disks {
        return Err(ZipError::SeveralDisks);
    }
    if directory.count > MAX_ENTRIES as u64 {
        return Err(ZipError::TooManyEntries);
    }
    let mut records = Vec::new();
    let mut at = directory.start;
    for _ in 0..directory.count {
        let (record, next) = record(&bytes, at)?;
        records.push(record);
        at = next;
    }
    if at != directory.end {
        return Err(ZipError::Uncovered { offset: at });
    }
    let mut names = HashSet::new();
    let mut entries = Vec::new();
    let mut spans = Vec::new();
    for record in records {
        if escapes(&record.name) {
            return Err(ZipError::EscapingName { name: record.name });
        }
        if !names.insert(record.name.clone()) {
            return Err(ZipError::RepeatedName { name: record.name });
        }
        let start = record.offset;
        let (entry, end) = entry(&bytes, record)?;
        spans.push((start, end));
        entries.push(entry);
    }
    spans.sort_unstable();
    spans.push((directory.start, directory.tail_end));
    let mut covered = 0;
    for (start, end) in spans {
        if start > covered {
            return Err(ZipError::Uncovered { offset: covered });
        }
        if start < covered {
            return Err(ZipError::Overlap { offset: start });
        }
        covered = end;
    }
    match covered.cmp(&(file.len() as u64)) {
        std::cmp::Ordering::Less => Err(ZipError::Uncovered { offset: covered }),
        std::cmp::Ordering::Greater => Err(ZipError::Truncated { offset: covered }),
        std::cmp::Ordering::Equal => Ok(entries),
    }
}
