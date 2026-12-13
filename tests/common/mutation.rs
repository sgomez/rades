//! Random changes to the bytes of a PDF.

use proptest::prelude::*;
use proptest::sample::Index;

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
