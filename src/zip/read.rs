//! Reading through the central directory, every byte of the file accounted for.

use std::cmp::Ordering;
use std::collections::HashSet;

use miniz_oxide::inflate::TINFLStatus;
use miniz_oxide::inflate::core::inflate_flags::TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF;
use miniz_oxide::inflate::core::{DecompressorOxide, decompress};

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
const END_LEN: u64 = 22;
pub(super) const UTF8: u16 = 1 << 11;
const ENCRYPTED: u16 = 1 | 1 << 6 | 1 << 13;
const DATA_DESCRIPTOR: u16 = 1 << 3;

struct Bytes<'a>(&'a [u8]);

impl Bytes<'_> {
    fn len(&self) -> u64 {
        self.0.len() as u64
    }

    fn slice(&self, at: u64, len: u64) -> Result<&[u8], ZipError> {
        let truncated = || ZipError::Truncated { offset: at };
        let start = usize::try_from(at).map_err(|_| truncated())?;
        let len = usize::try_from(len).map_err(|_| truncated())?;
        self.0
            .get(start..start.checked_add(len).ok_or_else(truncated)?)
            .ok_or_else(truncated)
    }

    fn array<const N: usize>(&self, at: u64) -> Result<[u8; N], ZipError> {
        let mut array = [0; N];
        array.copy_from_slice(self.slice(at, N as u64)?);
        Ok(array)
    }

    fn u16(&self, at: u64) -> Result<u16, ZipError> {
        self.array(at).map(u16::from_le_bytes)
    }

    fn u32(&self, at: u64) -> Result<u32, ZipError> {
        self.array(at).map(u32::from_le_bytes)
    }

    fn u64(&self, at: u64) -> Result<u64, ZipError> {
        self.array(at).map(u64::from_le_bytes)
    }
}

fn le64(bytes: &[u8], at: usize) -> Option<u64> {
    let mut array = [0; 8];
    array.copy_from_slice(bytes.get(at..at.checked_add(8)?)?);
    Some(u64::from_le_bytes(array))
}

/// Where the central directory is and what ends the file.
struct Directory {
    start: u64,
    end: u64,
    count: u64,
    /// Where the archive comment starts.
    comment: u64,
    /// Past the end record and the archive comment.
    tail_end: u64,
    disks: bool,
}

/// A whole archive read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Archive {
    /// In central directory order.
    pub(crate) entries: Vec<Entry>,
    pub(crate) comment: Vec<u8>,
}

/// The last end record, ZIP64 or not, whose central directory ends where it starts.
fn directory(bytes: &Bytes) -> Result<Directory, ZipError> {
    let len = bytes.len();
    if len < END_LEN {
        return Err(ZipError::NoEndRecord);
    }
    let lowest = len.saturating_sub(END_LEN + u64::from(MAX16));
    for at in (lowest..=len - END_LEN).rev() {
        if bytes.u32(at)? != END {
            continue;
        }
        if let Some(directory) = candidate(bytes, at)? {
            return Ok(directory);
        }
    }
    Err(ZipError::NoEndRecord)
}

fn candidate(bytes: &Bytes, at: u64) -> Result<Option<Directory>, ZipError> {
    let tail_end = at + END_LEN + u64::from(bytes.u16(at + 20)?);
    let mut disks = bytes.u16(at + 4)? != 0 || bytes.u16(at + 6)? != 0;
    let mut start = u64::from(bytes.u32(at + 16)?);
    let mut size = u64::from(bytes.u32(at + 12)?);
    let mut count = u64::from(bytes.u16(at + 10)?);
    let mut ends = at;
    if at >= 20 && bytes.u32(at - 20)? == LOCATOR {
        let record = bytes.u64(at - 12)?;
        let fits = bytes.u32(record).ok() == Some(END64)
            && bytes
                .u64(record + 4)
                .ok()
                .and_then(|len| record.checked_add(12)?.checked_add(len))
                == Some(at - 20);
        if !fits {
            return Ok(None);
        }
        disks |= bytes.u32(at - 16)? != 0 || bytes.u32(at - 4)? != 1;
        disks |= bytes.u32(record + 16)? != 0 || bytes.u32(record + 20)? != 0;
        count = bytes.u64(record + 32)?;
        size = bytes.u64(record + 40)?;
        start = bytes.u64(record + 48)?;
        ends = record;
    }
    Ok(
        (start.checked_add(size) == Some(ends)).then_some(Directory {
            start,
            end: ends,
            count,
            comment: at + END_LEN,
            tail_end,
            disks,
        }),
    )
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
    central: Vec<u8>,
    zip64_offset: Option<usize>,
}

fn record(bytes: &Bytes, at: u64) -> Result<(Record, u64), ZipError> {
    if bytes.u32(at)? != CENTRAL {
        return Err(ZipError::Truncated { offset: at });
    }
    let name_len = u64::from(bytes.u16(at + 28)?);
    let extra_len = u64::from(bytes.u16(at + 30)?);
    let comment_len = u64::from(bytes.u16(at + 32)?);
    let flags = bytes.u16(at + 8)?;
    let name_bytes = bytes.slice(at + 46, name_len)?.to_vec();
    let extra = bytes.slice(at + 46 + name_len, extra_len)?;
    let name = if flags & UTF8 == 0 {
        cp437::decode(&name_bytes)
    } else {
        String::from_utf8(name_bytes.clone()).map_err(|_| ZipError::InvalidName)?
    };
    let mut size = u64::from(bytes.u32(at + 24)?);
    let mut compressed = u64::from(bytes.u32(at + 20)?);
    let mut offset = u64::from(bytes.u32(at + 42)?);
    let mut disk = u32::from(bytes.u16(at + 34)?);
    let mut zip64_sizes = false;
    let mut zip64_offset = None;
    if let Some((data_at, data)) = field(extra, ZIP64) {
        let mut used = 0;
        // Where in `data` the value was, if there.
        let mut take = |value: &mut u64| {
            let found = le64(data, used)?;
            *value = found;
            used += 8;
            Some(used - 8)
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
            #[allow(clippy::cast_possible_truncation, reason = "within a record")]
            let name_end = (46 + name_len) as usize;
            zip64_offset = take(&mut offset).map(|found| name_end + data_at + found);
        }
        if disk == u32::from(MAX16) {
            if let Some(found) = data.get(used..used + 4) {
                disk = u32::from_le_bytes([found[0], found[1], found[2], found[3]]);
            }
        }
    }
    if disk != 0 {
        return Err(ZipError::SeveralDisks);
    }
    let end = at + 46 + name_len + extra_len + comment_len;
    let record = Record {
        name_bytes,
        name,
        flags,
        method: bytes.u16(at + 10)?,
        crc: bytes.u32(at + 16)?,
        compressed,
        size,
        offset,
        zip64_sizes,
        central: bytes.slice(at, end - at)?.to_vec(),
        zip64_offset,
    };
    Ok((record, end))
}

/// The data of the extra field `id`, and where in `extra` it starts.
fn field(extra: &[u8], id: u16) -> Option<(usize, &[u8])> {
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

/// Whether `name` is absolute or climbs out of the archive.
pub(crate) fn escapes(name: &str) -> bool {
    name.starts_with(['/', '\\'])
        || name.as_bytes().get(1) == Some(&b':')
        || name.split(['/', '\\']).any(|segment| segment == "..")
}

/// The entry `record` describes, its local bytes checked against it, and where they end.
fn entry(bytes: &Bytes, record: Record) -> Result<(Entry, u64), ZipError> {
    let name = record.name;
    let not_utf8 = record.flags & UTF8 == 0 && record.name_bytes.iter().any(|b| *b >= 0x80);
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
    let same = bytes.slice(at + 30, name_len)? == record.name_bytes
        && bytes.u16(at + 8)? == record.method
        && flags & (DATA_DESCRIPTOR | ENCRYPTED) == record.flags & DATA_DESCRIPTOR;
    if !same {
        return Err(mismatch());
    }
    let mut size = u64::from(bytes.u32(at + 22)?);
    let mut compressed = u64::from(bytes.u32(at + 18)?);
    let local_zip64 = field(extra, ZIP64).map(|(_, data)| data);
    if let Some(data) = local_zip64 {
        let mut used = 0;
        for value in [&mut size, &mut compressed] {
            if *value == u64::from(MAX32) {
                *value = le64(data, used).ok_or_else(mismatch)?;
                used += 8;
            }
        }
    }
    let described = flags & DATA_DESCRIPTOR != 0;
    // With a descriptor, some writers zero only some of these fields.
    let agrees = |local: u64, central: u64| local == central || described && local == 0;
    let agree = agrees(bytes.u32(at + 14)?.into(), record.crc.into())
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
        let (found, after) = if record.zip64_sizes || local_zip64.is_some() {
            let found = (bytes.u32(end)?, bytes.u64(end + 4)?, bytes.u64(end + 12)?);
            (found, end + 20)
        } else {
            let compressed = u64::from(bytes.u32(end + 4)?);
            let size = u64::from(bytes.u32(end + 8)?);
            ((bytes.u32(end)?, compressed, size), end + 12)
        };
        if found != (record.crc, record.compressed, record.size) {
            return Err(mismatch());
        }
        end = after;
    }
    let content = inflate(&name, method, data, record.size)?;
    if crc32(&content) != record.crc {
        return Err(ZipError::BadCrc { name });
    }
    let entry = Entry {
        name,
        not_utf8,
        compressed: method == Method::Deflate,
        local_extra: extra_len != 0,
        offset: at,
        content,
        raw: Some(Raw {
            local: bytes.slice(at, end - at)?.to_vec(),
            central: record.central,
            zip64_offset: record.zip64_offset,
        }),
    };
    Ok((entry, end))
}

fn inflate(name: &str, method: Method, data: &[u8], size: u64) -> Result<Vec<u8>, ZipError> {
    let bad = || ZipError::BadData {
        name: name.to_owned(),
    };
    match method {
        Method::Stored if data.len() as u64 == size => Ok(data.to_vec()),
        Method::Stored => Err(bad()),
        Method::Deflate => {
            if exceeds_ratio(size, data.len() as u64) {
                return Err(ZipError::CompressionRatio);
            }
            let limit = usize::try_from(size).map_err(|_| bad())?;
            let mut inflated = vec![0; limit];
            let (status, consumed, written) = decompress(
                &mut DecompressorOxide::new(),
                data,
                &mut inflated,
                0,
                TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF,
            );
            if status == TINFLStatus::Done && consumed == data.len() && written == limit {
                Ok(inflated)
            } else {
                Err(bad())
            }
        }
    }
}

fn exceeds_ratio(size: u64, compressed: u64) -> bool {
    size > RATIO_FLOOR && size / MAX_RATIO > compressed
}

/// A whole archive, every size checked against the limits before anything is inflated.
pub(crate) fn read(file: &[u8]) -> Result<Archive, ZipError> {
    let bytes = Bytes(file);
    let directory = directory(&bytes)?;
    if directory.disks {
        return Err(ZipError::SeveralDisks);
    }
    if directory.count > MAX_ENTRIES {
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
    let total = records
        .iter()
        .try_fold(0u64, |total, r| total.checked_add(r.size));
    if total.is_none_or(|total| exceeds_ratio(total, bytes.len())) {
        return Err(ZipError::CompressionRatio);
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
        match start.cmp(&covered) {
            Ordering::Greater => return Err(ZipError::Uncovered { offset: covered }),
            Ordering::Less => return Err(ZipError::Overlap { offset: start }),
            Ordering::Equal => covered = end,
        }
    }
    match covered.cmp(&bytes.len()) {
        Ordering::Less => Err(ZipError::Uncovered { offset: covered }),
        Ordering::Greater => Err(ZipError::Truncated { offset: covered }),
        Ordering::Equal => Ok(Archive {
            entries,
            comment: bytes
                .slice(directory.comment, directory.tail_end - directory.comment)?
                .to_vec(),
        }),
    }
}
