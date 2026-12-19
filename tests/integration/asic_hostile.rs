//! ZIP archives made to fool, exhaust or crash the reader of `Container::open`.

use crate::common;

use common::zip::{Descriptor, Item, Zip, asic_s, crc32};
use proptest::prelude::*;
use rades::Error;
use rades::asic::{Container, ZipError};

fn error(bytes: &[u8]) -> ZipError {
    match Container::open(bytes) {
        Err(Error::Zip(error)) => error,
        Err(error) => panic!("not a zip error: {error}"),
        Ok(_) => panic!("the container opened"),
    }
}

fn name(name: &str) -> String {
    name.to_owned()
}

fn sound() -> Zip {
    asic_s("a.txt", b"some data object", None)
}

/// The sound archive with `patch` applied to the local header of its data object.
fn patched_local(patch: impl Fn(&mut [u8])) -> Vec<u8> {
    let built = sound().build();
    let mut bytes = built.bytes;
    patch(&mut bytes[built.locals[1]..]);
    bytes
}

#[test]
fn a_local_header_unlike_its_central_record_is_an_error() {
    let renamed = patched_local(|local| local[30..35].copy_from_slice(b"b.txt"));
    let stored = patched_local(|local| local[8] = 0);
    let crc = patched_local(|local| local[14] ^= 1);
    let size = patched_local(|local| local[22] ^= 1);
    let encrypted = patched_local(|local| local[6] |= 1);

    for (case, bytes) in [
        ("name", renamed),
        ("method", stored),
        ("crc", crc),
        ("size", size),
        ("encryption", encrypted),
    ] {
        assert_eq!(
            error(&bytes),
            ZipError::HeaderMismatch {
                name: name("a.txt")
            },
            "{case}"
        );
    }
}

#[test]
fn an_entry_whose_local_header_is_inside_another_entry_is_an_error() {
    let hidden = Zip::new(vec![Item::stored("b.txt", b"hidden")]).build();
    let a = Item::stored("a.txt", &hidden.bytes[..hidden.central]);
    let mut zip = Zip::new(vec![
        Item::stored("mimetype", b"application/vnd.etsi.asic-e+zip"),
        a,
    ]);
    let inside = zip.build().locals[1] as u64 + 30 + 5;
    zip.items.push(Item {
        at: Some(inside),
        ..Item::stored("b.txt", b"hidden")
    });

    assert_eq!(error(&zip.bytes()), ZipError::Overlap { offset: inside });
}

#[test]
fn bytes_that_belong_to_no_record_are_an_error() {
    let gap = Zip {
        gap: b"junk".to_vec(),
        ..sound()
    };
    let after_entries = gap.build().central as u64 - 4;
    assert_eq!(
        error(&gap.bytes()),
        ZipError::Uncovered {
            offset: after_entries
        }
    );

    let sound = sound().bytes();
    let trailing = [sound.as_slice(), b"junk"].concat();
    assert_eq!(
        error(&trailing),
        ZipError::Uncovered {
            offset: sound.len() as u64
        }
    );
}

#[test]
fn a_bad_crc_is_an_error() {
    let mut zip = sound();
    zip.items[1].crc ^= 1;

    assert_eq!(
        error(&zip.bytes()),
        ZipError::BadCrc {
            name: name("a.txt")
        }
    );
}

#[test]
fn an_escaping_or_repeated_name_is_an_error() {
    for escaping in [
        "../evil.txt",
        "dir/../../evil.txt",
        "/etc/passwd",
        "\\evil",
        "C:evil",
    ] {
        let zip = asic_s(escaping, b"evil", None);
        assert_eq!(
            error(&zip.bytes()),
            ZipError::EscapingName {
                name: name(escaping)
            },
            "{escaping}"
        );
    }

    let mut zip = sound();
    zip.items.push(Item::deflated("a.txt", b"again"));
    assert_eq!(
        error(&zip.bytes()),
        ZipError::RepeatedName {
            name: name("a.txt")
        }
    );
}

#[test]
fn another_compression_method_is_an_error() {
    let mut zip = sound();
    zip.items[1].method = 12;

    assert_eq!(
        error(&zip.bytes()),
        ZipError::UnsupportedMethod {
            name: name("a.txt"),
            method: 12
        }
    );
}

#[test]
fn an_encrypted_entry_is_an_error() {
    for flag in [1, 1 << 6, 1 << 13] {
        let mut zip = sound();
        zip.items[1].flags |= flag;
        assert_eq!(
            error(&zip.bytes()),
            ZipError::Encrypted {
                name: name("a.txt")
            },
            "{flag:#x}"
        );
    }
}

#[test]
fn an_archive_on_several_disks_is_an_error() {
    for zip64 in [false, true] {
        let zip = Zip {
            disk: 1,
            zip64,
            ..sound()
        };
        assert_eq!(error(&zip.bytes()), ZipError::SeveralDisks, "zip64 {zip64}");
    }
}

#[test]
fn a_name_flagged_utf8_that_is_not_is_an_error() {
    let mut zip = sound();
    zip.items[1].name = b"caf\xe9.txt".to_vec();

    assert_eq!(error(&zip.bytes()), ZipError::InvalidName);
}

#[test]
fn more_entries_than_the_limit_are_refused_before_reading_them() {
    let at_limit: Vec<_> = (0..10_000)
        .map(|i| Item::stored(&format!("{i}"), b""))
        .collect();
    assert!(Container::open(&Zip::new(at_limit.clone()).bytes()).is_ok());

    let mut over = at_limit;
    over.push(Item::stored("one more", b""));
    assert_eq!(error(&Zip::new(over).bytes()), ZipError::TooManyEntries);
}

#[test]
fn an_entry_past_the_compression_ratio_is_refused_without_inflating_it() {
    let mut zip = sound();
    zip.items
        .push(Item::stored("padding.bin", &vec![0; 2 << 20]));
    zip.items[1].data = vec![0; 1 << 20];
    zip.items[1].size = 200 << 20;

    assert_eq!(error(&zip.bytes()), ZipError::CompressionRatio);
}

#[test]
fn many_entries_each_under_the_ratio_floor_are_a_bomb_too() {
    let zeros = deflated_zeros(1 << 20);
    let crc = crc32(&vec![0; 1 << 20]);
    let items: Vec<_> = (0..2_000)
        .map(|i| Item {
            data: zeros.clone(),
            size: 1 << 20,
            crc,
            ..Item::deflated(&format!("{i}"), b"")
        })
        .collect();

    assert_eq!(error(&Zip::new(items).bytes()), ZipError::CompressionRatio);
}

#[test]
fn an_entry_that_inflates_to_another_size_is_an_error() {
    let mut zip = sound();
    zip.items[1].size += 1;

    assert_eq!(
        error(&zip.bytes()),
        ZipError::BadData {
            name: name("a.txt")
        }
    );
}

#[test]
fn bytes_after_the_last_deflate_block_are_an_error() {
    let mut zip = sound();
    zip.items[1].data.extend_from_slice(b"junk");

    assert_eq!(
        error(&zip.bytes()),
        ZipError::BadData {
            name: name("a.txt")
        }
    );
}

#[test]
fn a_deflate_stream_without_its_final_block_is_an_error() {
    let mut zip = sound();
    let content = b"some data object";
    let len = u16::try_from(content.len()).unwrap();
    zip.items[1].data = [&[0][..], &len.to_le_bytes(), &(!len).to_le_bytes(), content].concat();

    assert_eq!(
        error(&zip.bytes()),
        ZipError::BadData {
            name: name("a.txt")
        }
    );
}

#[test]
fn an_empty_deflated_data_object_opens() {
    assert!(Container::open(&asic_s("a.txt", b"", None).bytes()).is_ok());
}

#[test]
fn an_archive_of_no_entries_opens() {
    assert!(Container::open(&Zip::default().bytes()).is_ok());
}

#[test]
fn an_end_record_farther_from_the_end_than_a_comment_reaches_is_not_found() {
    let bytes = [sound().bytes(), vec![0; 1 << 16]].concat();

    assert_eq!(error(&bytes), ZipError::NoEndRecord);
}

/// The sound archive with ZIP64 records, `patch` applied to it given where its end record is.
fn patched_zip64(patch: impl Fn(&mut [u8], usize)) -> Vec<u8> {
    let built = Zip {
        zip64: true,
        ..sound()
    }
    .build();
    let mut bytes = built.bytes;
    patch(&mut bytes, built.end);
    bytes
}

#[test]
fn a_zip64_end_record_of_another_length_is_not_found() {
    let bytes = patched_zip64(|bytes, end| bytes[end - 76 + 4] ^= 1);

    assert_eq!(error(&bytes), ZipError::NoEndRecord);
}

#[test]
fn any_disk_field_of_the_zip64_end_records_is_several_disks() {
    let locator = |at: usize| move |bytes: &mut [u8], end: usize| bytes[end - 20 + at] = 2;
    let record = |at: usize| move |bytes: &mut [u8], end: usize| bytes[end - 76 + at] = 1;

    for (case, bytes) in [
        ("locator disk", patched_zip64(locator(4))),
        ("locator disks", patched_zip64(locator(16))),
        ("record disk", patched_zip64(record(16))),
        ("record directory disk", patched_zip64(record(20))),
    ] {
        assert_eq!(error(&bytes), ZipError::SeveralDisks, "{case}");
    }
}

#[test]
fn a_zip64_archive_whose_central_directory_ends_in_a_comment_opens() {
    let mut zip = Zip {
        zip64: true,
        ..sound()
    };
    zip.items[1].comment = vec![b'x'; 20];

    assert!(Container::open(&zip.bytes()).is_ok());
}

#[test]
fn the_disk_of_an_entry_is_read_from_its_zip64_field() {
    let on = |disk| {
        let mut zip = Zip {
            zip64: true,
            ..sound()
        };
        zip.items[1].disk = Some(disk);
        zip.bytes()
    };

    assert!(Container::open(&on(0)).is_ok());
    assert_eq!(error(&on(1)), ZipError::SeveralDisks);
}

#[test]
fn a_zeroed_crc_without_a_data_descriptor_is_an_error() {
    let bytes = patched_local(|local| local[14..18].fill(0));

    assert_eq!(
        error(&bytes),
        ZipError::HeaderMismatch {
            name: name("a.txt")
        }
    );
}

#[test]
fn zip64_sizes_only_in_the_central_record_take_a_64_bit_data_descriptor() {
    let mut zip = Zip {
        zip64: true,
        local32: true,
        ..sound()
    };
    zip.items[1] = zip.items[1].clone().described(Descriptor::ALL_ZERO);

    assert!(Container::open(&zip.bytes()).is_ok());
}

#[test]
fn a_stored_entry_of_another_size_is_an_error() {
    let mut zip = sound();
    zip.items[1] = Item::stored("a.txt", b"some data object");
    zip.items[1].size += 1;

    assert_eq!(
        error(&zip.bytes()),
        ZipError::BadData {
            name: name("a.txt")
        }
    );
}

#[test]
fn an_entry_at_the_ratio_floor_opens() {
    let zeros = Item {
        data: deflated_zeros(1 << 20),
        size: 1 << 20,
        crc: crc32(&vec![0; 1 << 20]),
        ..Item::deflated("a.txt", b"")
    };

    assert!(Container::open(&Zip::new(vec![zeros]).bytes()).is_ok());
}

#[test]
fn an_entry_at_the_compression_ratio_opens() {
    let tail = deflated_zeros(2 << 20);
    let short = (2 << 20) / 100 - tail.len();
    let stored = short % 5;
    let mut data = [0, 0, 0, 0xFF, 0xFF].repeat(short / 5 - 1);
    let len = u8::try_from(stored).unwrap();
    data.extend([0, len, 0, !len, 0xFF]);
    data.extend(vec![0; stored]);
    data.extend(tail);
    let size = (2 << 20) + stored;
    assert_eq!(data.len(), size / 100);
    let zeros = Item {
        data,
        size: size as u64,
        crc: crc32(&vec![0; size]),
        ..Item::deflated("a.txt", b"")
    };

    assert!(Container::open(&Zip::new(vec![zeros]).bytes()).is_ok());
}

#[test]
fn a_name_without_the_utf8_flag_is_code_page_437() {
    let mut zip = sound();
    zip.items[1] = zip.items[1].clone().cp437(b"\x80.txt");
    let container = Container::open(&zip.bytes()).unwrap();

    assert_eq!(container.data_objects()[0].name(), "\u{C7}.txt");
}

#[test]
fn a_zip_error_says_what_is_wrong() {
    assert_eq!(
        ZipError::NoEndRecord.to_string(),
        "no end of central directory record fits the file"
    );
}

#[test]
fn a_truncated_archive_is_an_error() {
    let bytes = sound().bytes();
    for len in 0..bytes.len() {
        assert!(Container::open(&bytes[..len]).is_err(), "{len} bytes");
    }
}

fn deflated_zeros(len: usize) -> Vec<u8> {
    miniz_oxide::deflate::compress_to_vec(&vec![0; len], 10)
}

proptest! {
    #[test]
    fn malformed_input_never_panics(
        changes in prop::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 1..8),
        zip64 in any::<bool>(),
    ) {
        let mut zip = Zip { zip64, ..sound() };
        zip.items.push(Item::deflated("META-INF/signature.p7s", b"not a signature"));
        zip.comment = b"comment".to_vec();
        let mut bytes = zip.bytes();
        for (index, byte) in changes {
            let at = index.index(bytes.len());
            bytes[at] = byte;
        }
        if let Ok(container) = Container::open(&bytes) {
            let _ = container.data_objects();
            for file in container.signature_files() {
                let _ = file.cades();
            }
        }
    }

    #[test]
    fn random_bytes_never_panic(bytes in prop::collection::vec(any::<u8>(), 0..512)) {
        let _ = Container::open(&bytes);
    }
}
