//! The single-byte encodings, each table whole: what `iconv` says of bytes 0x80 to 0xFF.

use super::{METHODS, output};
use crate::xml::c14n::{Canonicalization, NodeSet};
use crate::xml::{Document, XmlError};

const LATIN_2: &str = "\
    \u{80}\u{81}\u{82}\u{83}\u{84}\u{85}\u{86}\u{87}\u{88}\u{89}\u{8A}\u{8B}\u{8C}\u{8D}\u{8E}\u{8F}\
    \u{90}\u{91}\u{92}\u{93}\u{94}\u{95}\u{96}\u{97}\u{98}\u{99}\u{9A}\u{9B}\u{9C}\u{9D}\u{9E}\u{9F}\
    \u{A0}Ą˘Ł¤ĽŚ§¨ŠŞŤŹ\u{AD}ŽŻ\
    °ą˛ł´ľśˇ¸šşťź˝žż\
    ŔÁÂĂÄĹĆÇČÉĘËĚÍÎĎ\
    ĐŃŇÓÔŐÖ×ŘŮÚŰÜÝŢß\
    ŕáâăäĺćçčéęëěíîď\
    đńňóôőö÷řůúűüýţ˙";

const LATIN_9: &str = "\
    \u{80}\u{81}\u{82}\u{83}\u{84}\u{85}\u{86}\u{87}\u{88}\u{89}\u{8A}\u{8B}\u{8C}\u{8D}\u{8E}\u{8F}\
    \u{90}\u{91}\u{92}\u{93}\u{94}\u{95}\u{96}\u{97}\u{98}\u{99}\u{9A}\u{9B}\u{9C}\u{9D}\u{9E}\u{9F}\
    \u{A0}¡¢£€¥Š§š©ª«¬\u{AD}®¯\
    °±²³Žµ¶·ž¹º»ŒœŸ¿\
    ÀÁÂÃÄÅÆÇÈÉÊËÌÍÎÏ\
    ÐÑÒÓÔÕÖ×ØÙÚÛÜÝÞß\
    àáâãäåæçèéêëìíîï\
    ðñòóôõö÷øùúûüýþÿ";

const WINDOWS_1252: &str = "\
    €‚ƒ„…†‡ˆ‰Š‹ŒŽ‘’“\
    ”•–—˜™š›œžŸ\u{A0}¡¢£¤\
    ¥¦§¨©ª«¬\u{AD}®¯°±²³´\
    µ¶·¸¹º»¼½¾¿ÀÁÂÃÄ\
    ÅÆÇÈÉÊËÌÍÎÏÐÑÒÓÔ\
    ÕÖ×ØÙÚÛÜÝÞßàáâãä\
    åæçèéêëìíîïðñòóô\
    õö÷øùúûüýþÿ";

/// The bytes windows-1252 gives no character.
const UNDEFINED: [u8; 5] = [0x81, 0x8D, 0x8F, 0x90, 0x9D];

fn tables() -> [(&'static str, &'static str, Vec<u8>); 3] {
    let all: Vec<u8> = (0x80..=0xFF).collect();
    let defined = all
        .iter()
        .copied()
        .filter(|b| !UNDEFINED.contains(b))
        .collect();
    [
        ("ISO-8859-2", LATIN_2, all.clone()),
        ("ISO-8859-15", LATIN_9, all),
        ("windows-1252", WINDOWS_1252, defined),
    ]
}

fn declared(label: &str, body: &[u8]) -> Vec<u8> {
    let head = format!("<?xml version=\"1.0\" encoding=\"{label}\"?><r>");
    [head.as_bytes(), body, b"</r>"].concat()
}

fn content(bytes: &[u8]) -> String {
    let document = Document::parse(bytes).unwrap_or_else(|e| panic!("{e}"));
    output(
        &document,
        &NodeSet::document(),
        &Canonicalization::new(METHODS[0], false),
    )
}

#[test]
fn every_byte_of_each_table_is_read_as_its_character() {
    for (label, characters, bytes) in tables() {
        let expected = format!("<r>{characters}</r>");
        assert_eq!(content(&declared(label, &bytes)), expected, "{label}");
    }
}

#[test]
fn a_byte_without_a_character_is_malformed_at_its_offset() {
    for byte in UNDEFINED {
        let xml = declared("windows-1252", &[b'a', byte]);
        let error = Document::parse(&xml).unwrap_err();
        let expected = XmlError::Malformed {
            offset: xml.len() - "</r>".len() - 1,
            reason: "byte with no character in windows-1252",
        };
        assert_eq!(error, expected, "{byte:#X}");
    }
}

#[test]
fn each_iana_name_is_read() {
    let names = [
        (
            "\u{104}",
            &[
                "ISO-8859-2",
                "ISO_8859-2",
                "iso-ir-101",
                "latin2",
                "l2",
                "csISOLatin2",
            ][..],
        ),
        (
            "\u{A1}",
            &["ISO-8859-15", "ISO_8859-15", "Latin-9", "csISO885915"],
        ),
        ("\u{A1}", &["windows-1252", "cswindows1252"]),
    ];
    for (a1, labels) in names {
        for label in labels {
            let xml = declared(label, &[0xA1]);
            assert_eq!(content(&xml), format!("<r>{a1}</r>"), "{label}");
        }
    }
}
