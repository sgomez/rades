mod errors;
mod fake;

use self::fake::{Fake, archive, zip64_end};
use super::crc::crc32;
use super::{DosTime, Entry, Method, ZipError, cp437, read, write};

const TIME: DosTime = DosTime {
    time: 0,
    date: 0x21,
};

fn names(entries: &[Entry]) -> Vec<&str> {
    entries.iter().map(|e| e.name.as_str()).collect()
}

#[test]
fn crc32_matches_the_check_value() {
    assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
}

#[test]
fn code_page_437_decodes_the_upper_half() {
    assert_eq!(cp437::decode(b"caf\x82 \xa4"), "café ñ");
}

#[test]
fn dos_time_comes_from_the_signing_time() {
    let time = DosTime::from_xml("2026-10-21T12:34:56Z");
    assert_eq!(time.date, 0b0101_1101_0101_0101);
    assert_eq!(time.time, 0b0110_0100_0101_1100);
}

#[test]
fn new_entries_round_trip() {
    let entries = vec![
        Entry::new(
            "mimetype",
            b"application/vnd.etsi.asic-e+zip".to_vec(),
            Method::Stored,
        ),
        Entry::new("a b/ñ.txt", b"hello hello hello".to_vec(), Method::Deflate),
        Entry::new("META-INF/", Vec::new(), Method::Stored),
    ];
    let bytes = write(&entries, TIME).unwrap();
    let read = read(&bytes).unwrap();
    assert_eq!(names(&read), ["mimetype", "a b/ñ.txt", "META-INF/"]);
    for (read, written) in read.iter().zip(&entries) {
        assert_eq!(read.content, written.content);
        assert_eq!(read.method, written.method);
        assert!(read.utf8);
    }
    assert_eq!(&bytes[..4], b"PK\x03\x04");
    assert_eq!(&bytes[28..30], [0, 0], "mimetype has no extra field");
    assert_eq!(&bytes[30..38], b"mimetype");
    assert_eq!(&bytes[38..69], b"application/vnd.etsi.asic-e+zip");
    let flags = u16::from_le_bytes([bytes[6], bytes[7]]);
    assert_eq!(flags & 8, 0, "no data descriptor");
}

#[test]
fn reads_data_descriptors_extra_fields_and_comments() {
    let bytes = archive(
        &[
            Fake::deflated("a.txt", b"some text some text")
                .descriptor()
                .extra(&[0x55, 0x54, 1, 0, 7])
                .comment(b"entry comment"),
            Fake::stored("b.bin", &[1, 2, 3]).descriptor_without_signature(),
        ],
        b"archive comment",
    );
    let entries = read(&bytes).unwrap();
    assert_eq!(names(&entries), ["a.txt", "b.bin"]);
    assert_eq!(entries[0].content, b"some text some text");
    assert!(entries[0].local_extra);
    assert_eq!(entries[1].content, [1, 2, 3]);
}

#[test]
fn reads_a_descriptor_whose_local_header_keeps_the_size() {
    let content = b"descriptor with a size up front";
    let mut bytes = archive(&[Fake::deflated("a.txt", content).descriptor()], b"");
    bytes[22..26].copy_from_slice(&u32::try_from(content.len()).unwrap().to_le_bytes());
    assert_eq!(read(&bytes).unwrap()[0].content, content);
}

#[test]
fn reads_zip64() {
    let bytes = zip64_end(archive(
        &[Fake::deflated("big.txt", b"zip64 zip64")
            .zip64()
            .descriptor()],
        b"",
    ));
    let entries = read(&bytes).unwrap();
    assert_eq!(entries[0].content, b"zip64 zip64");
    assert!(entries[0].raw.as_ref().unwrap().zip64_offset.is_some());
}

#[test]
fn reads_names_without_the_utf8_flag_as_code_page_437() {
    let bytes = archive(&[Fake::stored_raw(b"r\x82sum\x82.txt", b"x").flags(0)], b"");
    let entries = read(&bytes).unwrap();
    assert_eq!(entries[0].name, "résumé.txt");
    assert!(!entries[0].utf8);
}

#[test]
fn skips_a_false_end_record_in_the_comment() {
    let mut comment = b"PK\x05\x06".to_vec();
    comment.extend([0; 18]);
    let bytes = archive(&[Fake::stored("a", b"a")], &comment);
    assert_eq!(names(&read(&bytes).unwrap()), ["a"]);
}

#[test]
fn copied_entries_keep_their_bytes() {
    let foreign = archive(
        &[
            Fake::deflated("mimetype", b"application/vnd.etsi.asic-e+zip"),
            Fake::deflated("doc.txt", b"document document")
                .descriptor()
                .extra(&[9, 9, 0, 0]),
            Fake::stored("META-INF/x.xml", b"<x/>")
                .comment(b"kept")
                .zip64(),
        ],
        b"dropped",
    );
    let read_back = read(&foreign).unwrap();
    let mut entries = vec![Entry::new(
        "mimetype",
        read_back[0].content.clone(),
        Method::Stored,
    )];
    entries.extend(read_back[1..].iter().cloned());
    entries.push(Entry::new("new.txt", b"new".to_vec(), Method::Deflate));
    let rewritten = write(&entries, TIME).unwrap();
    let again = read(&rewritten).unwrap();
    assert_eq!(
        names(&again),
        ["mimetype", "doc.txt", "META-INF/x.xml", "new.txt"]
    );
    assert_eq!(again[0].method, Method::Stored);
    for (old, new) in read_back[1..].iter().zip(&again[1..3]) {
        let (old, new) = (old.raw.as_ref().unwrap(), new.raw.as_ref().unwrap());
        assert_eq!(old.local, new.local);
        assert_eq!(old.central.len(), new.central.len());
        assert_ne!(old.offset, new.offset);
    }
    let twice = write(&again, TIME).unwrap();
    assert_eq!(
        twice, rewritten,
        "rewriting what rades wrote changes nothing"
    );
}

#[test]
fn rejects_what_is_not_a_zip() {
    assert_eq!(read(b"not a zip"), Err(ZipError::NoEndRecord));
    assert_eq!(read(&[0; 100]), Err(ZipError::NoEndRecord));
}
