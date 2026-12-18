//! ZIP archives made to fool, exhaust or crash the reader of `Container::open`.

mod common;

use common::zip::{Item, Zip, asic_s, crc32};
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
    for flag in [1, 1 << 6 | 1, 1 << 13] {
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
