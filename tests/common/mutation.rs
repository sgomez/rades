//! Random changes to the bytes of a PDF, and everything that can be asked of what is left.

use std::time::Duration;

use proptest::prelude::*;
use proptest::sample::Index;
use rades::pades::{Document, Options, Place, Rect, Stamp};
use rades::validation::Context;
use rades::{DigestAlgorithm, SigningTime};

use super::SeededRng;
use super::pades::{RSA_SHA256, SIGNING_TIME};

#[derive(Debug, Clone)]
pub enum Change {
    Set(u8),
    Insert(Vec<u8>),
    Remove(usize),
    Repeat(usize),
}

fn change() -> impl Strategy<Value = Change> {
    let text = prop::sample::select(vec![
        "<<",
        ">>",
        "[",
        "]",
        "(",
        ")",
        "<",
        "/",
        "#",
        "%",
        "0",
        "9",
        "-1",
        "99999999999999999999",
        " 4 0 R ",
        " 6 0 R ",
        "null",
        "/Kids",
        "/Prev 9",
        "xref",
        "trailer",
        "stream",
        "endobj",
        "endstream",
        "/Filter /FlateDecode",
        "/Index [0 9]",
        "/XRefStm 9",
        "/Type /XRef",
        "/Type /ObjStm",
        "/V 2",
        "/R 3",
        "/R 6",
        "/Length 5",
        "/Identity",
        "/Crypt",
    ]);
    prop_oneof![
        any::<u8>().prop_map(Change::Set),
        text.prop_map(|text| Change::Insert(text.into())),
        (1..40usize).prop_map(Change::Remove),
        (1..200usize).prop_map(Change::Repeat),
    ]
}

pub fn changes() -> impl Strategy<Value = Vec<(Index, Change)>> {
    prop::collection::vec((any::<Index>(), change()), 1..6)
}

pub fn mutate(bytes: &mut Vec<u8>, changes: Vec<(Index, Change)>) {
    for (at, change) in changes {
        let at = at.index(bytes.len());
        match change {
            Change::Set(byte) => bytes[at] = byte,
            Change::Insert(text) => drop(bytes.splice(at..at, text)),
            Change::Remove(count) => drop(bytes.drain(at..bytes.len().min(at + count))),
            Change::Repeat(count) => {
                let part = bytes[at..bytes.len().min(at + count)].to_vec();
                drop(bytes.splice(at..at, part));
            }
        }
    }
}

/// Asks a PDF for its facts, checks and signs stamps in it, and time-stamps it. Any error is good, but
/// what [`Document::check_stamp`] refuses cannot be signed.
pub fn exercise(document: &Document<'_>) {
    let rng = &mut SeededRng::new(1);
    let _ = (document.pages(), document.permissions(), document.pdfa());
    let _ = document.revisions_after_signing();
    let _ = document.validate(&Context::new(Duration::from_secs(SIGNING_TIME)));
    for field in document.signature_fields() {
        let _ = field.position();
        let _ = field.signature().map(|s| (s.kind(), s.contents().len()));
        let _ =
            document.signature_time_stamp_request(field.name(), DigestAlgorithm::Sha256, None, rng);
    }
    let _ = document.document_time_stamp(DigestAlgorithm::Sha256, 100, rng);

    let certificate = super::certificate("signer-rsa");
    let time = SigningTime::from_unix_seconds(SIGNING_TIME).unwrap();
    let mut sign = |options: &Options| {
        let signed = document.sign(&certificate, RSA_SHA256, time, options, rng);
        signed.is_ok()
    };
    sign(&Options::default());
    let place = |page| Place::new(page, Rect::new(20.0, 20.0, 180.0, 80.0));
    for (field, places) in [(None, vec![place(0), place(1)]), (Some("Approval"), vec![])] {
        let stamp = Stamp::new(places)
            .text("Ana")
            .rubric(super::read("jpeg/gray.jpg"));
        let refused = document.check_stamp(&stamp, field).is_err();
        let options = Options::default().stamp(stamp);
        let options = match field {
            Some(name) => options.field(name),
            None => options,
        };
        assert!(!(sign(&options) && refused), "signed what was refused");
    }
}
