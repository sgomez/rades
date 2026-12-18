use super::fake::{Fake, archive, end_record};
use crate::zip::{MAX_ENTRIES, ZipError, read};

fn name(name: &str) -> String {
    name.to_owned()
}

fn fails(entries: &[Fake], error: ZipError) {
    assert_eq!(read(&archive(entries, b"")), Err(error));
}

#[test]
fn local_header_unlike_its_record() {
    let entry = Fake::stored("a.txt", b"a").local_name("b.txt");
    fails(
        &[entry],
        ZipError::HeaderMismatch {
            name: name("a.txt"),
        },
    );
}

#[test]
fn descriptor_unlike_its_record() {
    let mut bytes = archive(&[Fake::stored("a", b"abc").descriptor()], b"");
    bytes[37] ^= 1;
    assert_eq!(
        read(&bytes),
        Err(ZipError::HeaderMismatch { name: name("a") })
    );
}

#[test]
fn overlapping_entries() {
    let inner = archive(&[Fake::stored("b", b"x")], b"");
    let local = &inner[..=31];
    let bytes = archive(
        &[Fake::stored("a", local), Fake::stored("b", b"x").offset(31)],
        b"",
    );
    assert_eq!(read(&bytes), Err(ZipError::Overlap { offset: 31 }));
}

#[test]
fn uncovered_bytes() {
    let bytes = archive(&[Fake::stored("a", b"abc")], b"");
    let mut leading = b"junk".to_vec();
    leading.extend(&bytes);
    assert!(read(&leading).is_err());
    let mut trailing = bytes.clone();
    trailing.extend(b"junk");
    assert_eq!(
        read(&trailing),
        Err(ZipError::Uncovered {
            offset: bytes.len() as u64
        })
    );
    let gap = archive(&[Fake::stored("a", b"abc").data(b"abcdef").size(3)], b"");
    assert!(matches!(read(&gap), Err(ZipError::BadData { .. })));
}

#[test]
fn bad_crc() {
    fails(
        &[Fake::deflated("a", b"abc").crc(7)],
        ZipError::BadCrc { name: name("a") },
    );
}

#[test]
fn escaping_names() {
    for bad in ["../a", "/a", "a/../../b", "C:/a", "\\a"] {
        fails(
            &[Fake::stored(bad, b"")],
            ZipError::EscapingName { name: name(bad) },
        );
    }
}

#[test]
fn repeated_names() {
    fails(
        &[Fake::stored("a", b"1"), Fake::stored("a", b"2")],
        ZipError::RepeatedName { name: name("a") },
    );
}

#[test]
fn other_methods() {
    fails(
        &[Fake::stored("a", b"abc").method(12)],
        ZipError::UnsupportedMethod {
            name: name("a"),
            method: 12,
        },
    );
}

#[test]
fn encryption() {
    fails(
        &[Fake::stored("a", b"abc").flags(1)],
        ZipError::Encrypted { name: name("a") },
    );
}

#[test]
fn several_disks() {
    fails(&[Fake::stored("a", b"abc").disk(1)], ZipError::SeveralDisks);
    let mut bytes = archive(&[Fake::stored("a", b"abc")], b"");
    let at = bytes.len() - 22 + 4;
    bytes[at] = 1;
    assert_eq!(read(&bytes), Err(ZipError::SeveralDisks));
}

#[test]
fn too_many_entries() {
    let count = u16::try_from(MAX_ENTRIES + 1).unwrap();
    assert_eq!(
        read(&end_record(count, 0, 0, b"")),
        Err(ZipError::TooManyEntries)
    );
    let entries: Vec<Fake> = (0..=MAX_ENTRIES)
        .map(|i| Fake::stored(&i.to_string(), b""))
        .collect();
    fails(&entries, ZipError::TooManyEntries);
}

#[test]
fn compression_ratio() {
    let zeros = vec![0; 4 << 20];
    fails(
        &[Fake::deflated("bomb", &zeros)],
        ZipError::CompressionRatio { name: name("bomb") },
    );
}

#[test]
fn size_unlike_the_data() {
    fails(
        &[Fake::deflated("a", b"abcabc").size(5)],
        ZipError::BadData { name: name("a") },
    );
}

#[test]
fn invalid_utf8_name() {
    fails(&[Fake::stored_raw(b"\xff", b"")], ZipError::InvalidName);
}
