use der::DateTime;

use super::read::{CENTRAL, END, END64, LOCAL, LOCATOR, MAX16, MAX32, UTF8, ZIP64};
use super::write::{Headers, end};
use super::{DosTime, Method, ZipError};

const GIB4: u64 = 1 << 32;

fn u16_at(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap())
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

fn u64_at(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
}

/// The values of a ZIP64 extra field, the only field rades writes.
fn zip64(extra: &[u8]) -> Vec<u64> {
    if extra.is_empty() {
        return Vec::new();
    }
    assert_eq!(u16_at(extra, 0), ZIP64);
    let len = usize::from(u16_at(extra, 2));
    assert_eq!(extra.len(), 4 + len);
    extra[4..].chunks(8).map(|v| u64_at(v, 0)).collect()
}

#[derive(Debug, PartialEq, Eq)]
struct Fields {
    version: u16,
    method: u16,
    time: u16,
    date: u16,
    crc: u32,
    compressed: u32,
    size: u32,
    zip64: Vec<u64>,
}

fn local(bytes: &[u8]) -> Fields {
    assert_eq!(u32_at(bytes, 0), LOCAL);
    assert_eq!(u16_at(bytes, 6), UTF8);
    let name = usize::from(u16_at(bytes, 26));
    let extra = usize::from(u16_at(bytes, 28));
    assert_eq!(bytes.len(), 30 + name + extra);
    Fields {
        version: u16_at(bytes, 4),
        method: u16_at(bytes, 8),
        time: u16_at(bytes, 10),
        date: u16_at(bytes, 12),
        crc: u32_at(bytes, 14),
        compressed: u32_at(bytes, 18),
        size: u32_at(bytes, 22),
        zip64: zip64(&bytes[30 + name..]),
    }
}

/// The fields of a central record and the offset it gives.
fn central(bytes: &[u8]) -> (Fields, u32) {
    assert_eq!(u32_at(bytes, 0), CENTRAL);
    assert_eq!(u16_at(bytes, 4), u16_at(bytes, 6));
    assert_eq!(u16_at(bytes, 8), UTF8);
    let name = usize::from(u16_at(bytes, 28));
    let extra = usize::from(u16_at(bytes, 30));
    assert_eq!(bytes[32..42], [0; 10]);
    assert_eq!(bytes.len(), 46 + name + extra);
    let fields = Fields {
        version: u16_at(bytes, 6),
        method: u16_at(bytes, 10),
        time: u16_at(bytes, 12),
        date: u16_at(bytes, 14),
        crc: u32_at(bytes, 16),
        compressed: u32_at(bytes, 20),
        size: u32_at(bytes, 24),
        zip64: zip64(&bytes[46 + name..]),
    };
    (fields, u32_at(bytes, 42))
}

fn headers(method: Method, size: u64, compressed: u64, offset: u64) -> Headers<'static> {
    Headers {
        name: "a.txt",
        method,
        time: DosTime::from(DateTime::new(2026, 1, 1, 0, 0, 0).unwrap()),
        crc: 0x1234_5678,
        size,
        compressed,
        offset,
    }
}

fn fields(version: u16, compressed: u32, size: u32, zip64: Vec<u64>) -> Fields {
    Fields {
        version,
        method: 8,
        time: 0,
        date: 46 << 9 | 1 << 5 | 1,
        crc: 0x1234_5678,
        compressed,
        size,
        zip64,
    }
}

fn dos(year: u16, month: u8, day: u8, hour: u8, minutes: u8, seconds: u8) -> (u16, u16) {
    let time = DosTime::from(DateTime::new(year, month, day, hour, minutes, seconds).unwrap());
    let (local, _) = Headers {
        time,
        ..headers(Method::Stored, 0, 0, 0)
    }
    .records()
    .unwrap();
    (u16_at(&local, 10), u16_at(&local, 12))
}

#[test]
fn a_header_dates_an_entry_in_its_fields() {
    assert_eq!(
        dos(1980, 6, 15, 12, 30, 11),
        (12 << 11 | 30 << 5 | 5, 6 << 5 | 15)
    );
}

#[test]
fn a_header_clamps_a_date_before_1980_to_its_first_day() {
    assert_eq!(dos(1975, 6, 15, 12, 30, 10), (0, 1 << 5 | 1));
}

#[test]
fn a_header_clamps_a_date_past_2107_to_its_last_year() {
    assert_eq!(dos(2200, 3, 4, 0, 0, 0).1, 127 << 9 | 3 << 5 | 4);
}

#[test]
fn a_stored_entry_needs_version_1_0() {
    let (local, central) = headers(Method::Stored, 3, 3, 9).records().unwrap();
    let expected = Fields {
        method: 0,
        ..fields(10, 3, 3, vec![])
    };
    assert_eq!(self::local(&local), expected);
    assert_eq!(self::central(&central), (expected, 9));
}

#[test]
fn a_deflated_entry_needs_version_2_0() {
    let (local, central) = headers(Method::Deflate, 30, 7, 9).records().unwrap();
    let expected = fields(20, 7, 30, vec![]);
    assert_eq!(self::local(&local), expected);
    assert_eq!(self::central(&central), (expected, 9));
}

#[test]
fn a_size_of_4_gib_moves_both_local_sizes_to_zip64() {
    let size = u64::from(MAX32);
    let (local, central) = headers(Method::Deflate, size, 7, 9).records().unwrap();
    assert_eq!(self::local(&local), fields(45, MAX32, MAX32, vec![size, 7]));
    assert_eq!(
        self::central(&central),
        (fields(45, 7, MAX32, vec![size]), 9)
    );
}

#[test]
fn a_compressed_size_past_4_gib_moves_both_local_sizes_to_zip64() {
    let compressed = GIB4 + 1;
    let (local, central) = headers(Method::Deflate, 30, compressed, 9)
        .records()
        .unwrap();
    assert_eq!(
        self::local(&local),
        fields(45, MAX32, MAX32, vec![30, compressed])
    );
    assert_eq!(
        self::central(&central),
        (fields(45, MAX32, 30, vec![compressed]), 9)
    );
}

#[test]
fn an_offset_past_4_gib_moves_only_the_central_offset_to_zip64() {
    let offset = GIB4;
    let (local, central) = headers(Method::Deflate, 30, 7, offset).records().unwrap();
    assert_eq!(self::local(&local), fields(45, 7, 30, vec![]));
    assert_eq!(
        self::central(&central),
        (fields(45, 7, 30, vec![offset]), MAX32)
    );
}

#[test]
fn the_central_zip64_field_keeps_size_compressed_and_offset_in_order() {
    let (size, compressed, offset) = (GIB4 + 3, GIB4 + 2, GIB4 + 1);
    let (_, central) = headers(Method::Deflate, size, compressed, offset)
        .records()
        .unwrap();
    assert_eq!(
        self::central(&central),
        (
            fields(45, MAX32, MAX32, vec![size, compressed, offset]),
            MAX32
        )
    );
}

#[test]
fn a_name_of_65535_bytes_is_too_long() {
    let name = "a".repeat(usize::from(MAX16));
    let result = Headers {
        name: &name,
        ..headers(Method::Stored, 0, 0, 0)
    }
    .records();
    assert_eq!(result, Err(ZipError::NameTooLong { name }));
}

#[test]
fn a_name_of_65534_bytes_fits() {
    let name = "a".repeat(usize::from(MAX16) - 1);
    let (local, _) = Headers {
        name: &name,
        ..headers(Method::Stored, 0, 0, 0)
    }
    .records()
    .unwrap();
    assert_eq!(&local[30..], name.as_bytes());
}

/// The count, size and start of an end record and its comment.
fn end_record(bytes: &[u8]) -> (u16, u32, u32, &[u8]) {
    assert_eq!(u32_at(bytes, 0), END);
    assert_eq!(u32_at(bytes, 4), 0);
    assert_eq!(u16_at(bytes, 8), u16_at(bytes, 10));
    assert_eq!(usize::from(u16_at(bytes, 20)), bytes.len() - 22);
    (
        u16_at(bytes, 10),
        u32_at(bytes, 12),
        u32_at(bytes, 16),
        &bytes[22..],
    )
}

/// The count, size and start of a ZIP64 end record, the offset its locator gives, and the rest.
fn zip64_end_record(bytes: &[u8]) -> (u64, u64, u64, u64, &[u8]) {
    assert_eq!(u32_at(bytes, 0), END64);
    assert_eq!(u64_at(bytes, 4), 44);
    assert_eq!(u16_at(bytes, 12), 45);
    assert_eq!(u16_at(bytes, 14), 45);
    assert_eq!(bytes[16..24], [0; 8]);
    assert_eq!(u64_at(bytes, 24), u64_at(bytes, 32));
    assert_eq!(u32_at(bytes, 56), LOCATOR);
    assert_eq!(u32_at(bytes, 60), 0);
    assert_eq!(u32_at(bytes, 72), 1);
    (
        u64_at(bytes, 24),
        u64_at(bytes, 40),
        u64_at(bytes, 48),
        u64_at(bytes, 64),
        &bytes[76..],
    )
}

#[test]
fn a_small_directory_ends_with_the_end_record_only() {
    let bytes = end(2, 100, 50, b"hi");
    assert_eq!(end_record(&bytes), (2, 50, 100, &b"hi"[..]));
}

#[test]
fn a_directory_of_65535_entries_needs_zip64() {
    let bytes = end(u64::from(MAX16), 100, 50, b"");
    let (count, size, start, locator, rest) = zip64_end_record(&bytes);
    assert_eq!(
        (count, size, start, locator),
        (u64::from(MAX16), 50, 100, 150)
    );
    assert_eq!(end_record(rest), (MAX16, 50, 100, &b""[..]));
}

#[test]
fn a_directory_past_4_gib_needs_zip64() {
    let bytes = end(2, GIB4, 50, b"");
    let (count, size, start, locator, rest) = zip64_end_record(&bytes);
    assert_eq!((count, size, start, locator), (2, 50, GIB4, GIB4 + 50));
    assert_eq!(end_record(rest), (2, 50, MAX32, &b""[..]));
}

#[test]
fn a_directory_of_4_gib_needs_zip64() {
    let size = u64::from(MAX32);
    let bytes = end(2, 100, size, b"");
    let (count, size64, start, locator, rest) = zip64_end_record(&bytes);
    assert_eq!((count, size64, start, locator), (2, size, 100, size + 100));
    assert_eq!(end_record(rest), (2, MAX32, 100, &b""[..]));
}
