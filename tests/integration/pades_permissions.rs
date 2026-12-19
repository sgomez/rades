//! What the permissions of an encrypted PDF allow to whoever opens it without the owner password.

use crate::common;

use common::pades::{RSA_SHA256, SIGNING_TIME};
use common::pdf::one_page;
use common::{SeededRng, read};
use rades::pades::{Document, Options, PdfError, Place, Rect, Stamp};
use rades::{Error, SigningTime};

const REVISIONS: [u8; 4] = [2, 3, 4, 6];

/// The bits 4, 6 and 9 of `/P` that a file has, as `tests/permissions` names them.
fn names(bits: [bool; 3]) -> String {
    let named: String = [(bits[0], '4'), (bits[1], '6'), (bits[2], '9')]
        .iter()
        .filter(|(set, _)| *set)
        .map(|(_, digit)| digit)
        .collect();
    if named.is_empty() {
        "none".to_owned()
    } else {
        named
    }
}

fn all_bits() -> Vec<[bool; 3]> {
    (0..8)
        .map(|n| [n & 1 != 0, n & 2 != 0, n & 4 != 0])
        .collect()
}

/// ISO 32000-1 Table 22, as the spec reads it: bit 9 exists from revision 3.
fn allowed(revision: u8, [modify, annotate, fill]: [bool; 3]) -> (bool, bool) {
    let new_field = modify && annotate;
    let existing = annotate || (fill && revision >= 3);
    (new_field, existing)
}

fn file(revision: u8, bits: [bool; 3]) -> Option<Vec<u8>> {
    file_with(revision, bits, "")
}

/// `pages` is empty, or `-two-pages` for a second page and a field with a box in the first.
fn file_with(revision: u8, bits: [bool; 3], pages: &str) -> Option<Vec<u8>> {
    if revision == 2 && bits[2] {
        return None;
    }
    Some(read(&format!(
        "permissions/r{revision}-{}{pages}.pdf",
        names(bits)
    )))
}

fn sign(document: &Document<'_>, options: &Options) -> (Result<(), Error>, bool) {
    let rng = &mut SeededRng::new(1);
    let time = SigningTime::from_unix_seconds(SIGNING_TIME).unwrap();
    let certificate = common::certificate("signer-rsa");
    let done = document.sign(&certificate, RSA_SHA256, time, options, rng);
    (done.map(|_| ()), rng.is_untouched())
}

#[test]
fn the_permissions_of_each_revision_and_password() {
    for revision in REVISIONS {
        for bits in all_bits() {
            let Some(pdf) = file(revision, bits) else {
                continue;
            };
            let (new_field, existing) = allowed(revision, bits);
            let label = format!("r{revision} {bits:?}");
            let user = Document::open_with_password(&pdf, "user").unwrap();
            let permits = user.permissions();
            assert_eq!(permits.new_field, new_field, "{label}");
            assert_eq!(permits.existing_field, existing, "{label}");
            for (options, permitted) in [
                (Options::default(), new_field),
                (Options::default().field("Approval"), existing),
            ] {
                let (signed, untouched) = sign(&user, &options);
                if permitted {
                    signed.unwrap();
                } else {
                    assert_eq!(
                        signed,
                        Err(PdfError::OperationNotPermitted.into()),
                        "{label}"
                    );
                    assert!(untouched, "{label}");
                }
            }
        }
    }
}

/// A stamp in a new field with a copy, in `Approval` with none and in `Approval` with one.
fn stamps() -> [Options; 3] {
    let place = |page| Place::new(page, Rect::new(10.0, 100.0, 110.0, 150.0));
    let shown = |places: &[Place]| Options::default().stamp(Stamp::new(places).text("Ana"));
    [
        shown(&[place(0), place(1)]),
        shown(&[]).field("Approval"),
        shown(&[place(1)]).field("Approval"),
    ]
}

#[test]
fn copies_of_a_stamp_need_bit_6_whatever_the_field() {
    for revision in REVISIONS {
        for bits in all_bits() {
            let Some(pdf) = file_with(revision, bits, "-two-pages") else {
                continue;
            };
            let (new_field, existing) = allowed(revision, bits);
            let label = format!("r{revision} {bits:?}");
            let user = Document::open_with_password(&pdf, "user").unwrap();
            assert_eq!(user.permissions().stamp_copies, bits[1], "{label}");
            let permitted = [new_field, existing, bits[1]];
            for (options, permitted) in stamps().iter().zip(permitted) {
                let (signed, untouched) = sign(&user, options);
                if permitted {
                    signed.unwrap();
                } else {
                    let error = PdfError::OperationNotPermitted;
                    assert_eq!(signed, Err(error.into()), "{label}");
                    assert!(untouched, "{label}");
                }
            }
            let owner = Document::open_with_password(&pdf, "owner").unwrap();
            assert!(owner.permissions().stamp_copies, "{label}");
            for options in stamps() {
                sign(&owner, &options).0.unwrap();
            }
        }
    }
}

#[test]
fn the_owner_password_allows_everything() {
    for revision in REVISIONS {
        for bits in all_bits() {
            let Some(pdf) = file(revision, bits) else {
                continue;
            };
            let owner = Document::open_with_password(&pdf, "owner").unwrap();
            let permits = owner.permissions();
            assert!(permits.new_field && permits.existing_field);
            sign(&owner, &Options::default()).0.unwrap();
            sign(&owner, &Options::default().field("Approval"))
                .0
                .unwrap();
        }
    }
}

#[test]
fn a_pdf_that_is_not_encrypted_allows_everything() {
    let pdf = one_page("", &[]).build();
    let permits = Document::open(&pdf).unwrap().permissions();
    assert!(permits.new_field && permits.existing_field && permits.stamp_copies);
}
