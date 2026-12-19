//! XML made to be read differently by different readers, or to exhaust one.

use std::fmt::Write as _;

use proptest::prelude::*;
use proptest::sample::Index;
use rades::Error;
use rades::xades::{Document, XmlError};

fn error(bytes: &[u8]) -> XmlError {
    match Document::open(bytes) {
        Err(Error::Xml(error)) => error,
        Err(error) => panic!("not an xml error: {error}"),
        Ok(_) => panic!("the xml opened: {}", String::from_utf8_lossy(bytes)),
    }
}

fn malformed_at(bytes: &[u8]) -> usize {
    match error(bytes) {
        XmlError::Malformed { offset, .. } => offset,
        other => panic!("not malformed: {other}"),
    }
}

fn utf16le(text: &str) -> Vec<u8> {
    std::iter::once(0xFEFF)
        .chain(text.encode_utf16())
        .flat_map(u16::to_le_bytes)
        .collect()
}

#[test]
fn what_is_not_well_formed_is_refused_where_it_goes_wrong() {
    for (xml, offset) in [
        ("", 0),
        ("text", 0),
        ("<r>", 3),
        ("<r></s>", 3),
        ("<r/><s/>", 4),
        ("<r/>text", 4),
        ("<r a='1' a='2'/>", 9),
        ("<r a='<'/>", 6),
        ("<r a=1/>", 5),
        ("<r>&nbsp;</r>", 3),
        ("<r>&#0;</r>", 3),
        ("<r>&#xD800;</r>", 3),
        ("<r>]]></r>", 3),
        ("<r><!-- a -- b --></r>", 10),
        ("<r><?xml version='1.0'?></r>", 3),
        ("<r>\u{1}</r>", 3),
        (
            "<?xml version='1.0' encoding='UTF-8' standalone='maybe'?><r/>",
            47,
        ),
        ("<?xml version='1.0'?><?xml version='1.0'?><r/>", 21),
        ("<?xml version='1.0'encoding='UTF-8'?><r/>", 19),
        ("<?xml version='1.0' encoding='U@8'?><r/>", 28),
        ("<r a='1'b='2'/>", 8),
        ("<r><?pi\"x\"?></r>", 7),
    ] {
        assert_eq!(malformed_at(xml.as_bytes()), offset, "{xml}");
    }
}

#[test]
fn what_is_not_namespace_well_formed_is_refused() {
    for (xml, offset) in [
        ("<p:r/>", 0),
        ("<r p:a='1'/>", 3),
        ("<r xmlns:a='urn:x' xmlns:b='urn:x' a:i='1' b:i='2'/>", 43),
        ("<r xmlns:p=''/>", 3),
        ("<r xmlns:='urn:x'/>", 3),
        ("<r xmlns:a:b='urn:x'/>", 3),
        ("<r xmlns:xmlns='urn:x'/>", 3),
        ("<r xmlns:p='http://www.w3.org/2000/xmlns/'/>", 3),
        ("<r xmlns:xml='urn:x'/>", 3),
        ("<r xmlns:p='http://www.w3.org/XML/1998/namespace'/>", 3),
        ("<xmlns:r/>", 0),
        ("<a:b:c xmlns:a='urn:a'/>", 0),
        ("<r><p:x xmlns:p='urn:p'/><p:y/></r>", 25),
    ] {
        assert_eq!(malformed_at(xml.as_bytes()), offset, "{xml}");
    }
}

#[test]
fn a_refusal_says_why() {
    let malformed = |offset, reason| XmlError::Malformed { offset, reason };
    assert_eq!(
        error(b"<xmlns:r/>"),
        malformed(0, "the xmlns prefix names no element or attribute")
    );
    assert_eq!(error(b"<r>abc"), malformed(6, "unclosed element"));
    assert_eq!(
        error(&nested(101)).to_string(),
        "xml exceeds the limit on element depth"
    );
}

#[test]
fn the_offset_is_a_byte_of_the_file_whatever_its_encoding() {
    assert_eq!(malformed_at(&utf16le("<r>\u{20AC}</s>")), 2 + 2 * 4);
    assert_eq!(malformed_at("<r>\u{20AC}</s>".as_bytes()), 6);
    let latin1 = b"<?xml version='1.0' encoding='ISO-8859-1'?><r>\xF1</s>";
    assert_eq!(malformed_at(latin1), latin1.len() - 4);
}

#[test]
fn any_document_type_declaration_is_refused() {
    let entities = "<!DOCTYPE r [<!ENTITY a \"b\"><!ENTITY c \"&a;&a;&a;&a;\">]><r>&c;</r>";
    let declared = format!("<?xml version='1.0'?>\n{entities}");
    let external = "<!DOCTYPE r SYSTEM \"http://example.com/r.dtd\"><r/>";
    for (xml, offset) in [(entities, 0), (&declared, 22), (external, 0)] {
        assert_eq!(error(xml.as_bytes()), XmlError::Doctype { offset }, "{xml}");
    }
}

#[test]
fn a_version_other_than_1_0_is_refused() {
    for version in ["1.1", "2.0", "1.0.1"] {
        let xml = format!("<?xml version='{version}'?><r/>");
        assert_eq!(error(xml.as_bytes()), XmlError::Version(version.into()));
    }
}

#[test]
fn an_unsupported_encoding_is_refused() {
    for label in ["windows-1252", "ISO-8859-15", "Shift_JIS"] {
        let xml = format!("<?xml version='1.0' encoding='{label}'?><r/>");
        let expected = XmlError::UnsupportedEncoding(label.into());
        assert_eq!(error(xml.as_bytes()), expected);
    }
    let utf32: Vec<u8> = "<r/>"
        .chars()
        .flat_map(|c| u32::from(c).to_be_bytes())
        .collect();
    assert_eq!(
        error(&utf32),
        XmlError::UnsupportedEncoding("UTF-32".into())
    );
}

#[test]
fn an_encoding_that_contradicts_the_byte_order_mark_is_refused() {
    let mismatch = |declared: &str, found| XmlError::EncodingMismatch {
        declared: declared.into(),
        found,
    };
    let utf8_mark = b"\xEF\xBB\xBF<?xml version='1.0' encoding='ISO-8859-1'?><r/>";
    assert_eq!(
        error(utf8_mark),
        mismatch("ISO-8859-1", "a utf-8 byte order mark")
    );
    for label in ["UTF-8", "UTF-16BE", "US-ASCII"] {
        let xml = utf16le(&format!("<?xml version='1.0' encoding='{label}'?><r/>"));
        let expected = mismatch(label, "a utf-16 little-endian byte order mark");
        assert_eq!(error(&xml), expected);
    }
    let no_mark = b"<?xml version='1.0' encoding='UTF-16'?><r/>";
    assert_eq!(
        error(no_mark),
        mismatch("UTF-16", "no utf-16 byte order mark")
    );
    let utf16be = |text: &str| -> Vec<u8> {
        std::iter::once(0xFEFF)
            .chain(text.encode_utf16())
            .flat_map(u16::to_be_bytes)
            .collect()
    };
    for label in ["UTF-16", "UTF-16BE"] {
        let xml = utf16be(&format!("<?xml version='1.0' encoding='{label}'?><r/>"));
        assert!(Document::open(&xml).is_ok(), "{label}");
    }
    assert_eq!(
        error(&utf16be("<?xml version='1.0' encoding='UTF-8'?><r/>")),
        mismatch("UTF-8", "a utf-16 big-endian byte order mark")
    );
    let utf16_without_mark: Vec<u8> = "<r/>".encode_utf16().flat_map(u16::to_le_bytes).collect();
    assert_eq!(malformed_at(&utf16_without_mark), 0);
}

#[test]
fn bytes_the_encoding_does_not_define_are_refused() {
    assert_eq!(malformed_at(b"<r>\xC3</r>"), 3);
    assert_eq!(
        malformed_at(b"<?xml version='1.0' encoding='US-ASCII'?><r>\xF1</r>"),
        44
    );
    let mut unpaired = utf16le("<r>x</r>");
    unpaired[8..10].copy_from_slice(&0xD800u16.to_le_bytes());
    assert_eq!(malformed_at(&unpaired), 8);
    let mut after_a_pair = utf16le("<r>\u{10000}x</r>");
    after_a_pair[12..14].copy_from_slice(&0xD800u16.to_le_bytes());
    assert_eq!(malformed_at(&after_a_pair), 12);
    let mut odd = utf16le("<r/>");
    odd.push(b' ');
    assert_eq!(malformed_at(&odd), 10);
}

#[test]
fn a_relative_namespace_name_is_refused() {
    for uri in ["relative", "../ns", "#frag", "1urn:x"] {
        for xml in [
            format!("<r xmlns='{uri}'/>"),
            format!("<r xmlns:p='{uri}'/>"),
        ] {
            assert_eq!(
                error(xml.as_bytes()),
                XmlError::RelativeNamespace(uri.into())
            );
        }
    }
}

fn nested(levels: usize) -> Vec<u8> {
    ["<a>".repeat(levels), "</a>".repeat(levels)]
        .concat()
        .into_bytes()
}

#[test]
fn a_document_deeper_than_100_levels_is_refused() {
    assert!(Document::open(&nested(100)).is_ok());
    assert_eq!(error(&nested(101)), XmlError::Limit("element depth"));
    assert_eq!(error(&nested(1_000_000)), XmlError::Limit("element depth"));
}

#[test]
fn a_document_with_too_many_nodes_is_refused() {
    let most = ["<r>", &"<a/>".repeat((1 << 20) - 1), "</r>"].concat();
    assert!(Document::open(most.as_bytes()).is_ok());
    let elements = ["<r>", &"<a/>".repeat(1 << 20), "</r>"].concat();
    assert_eq!(
        error(elements.as_bytes()),
        XmlError::Limit("nodes and attributes")
    );
    let attributes = (0..1 << 20).fold(String::new(), |mut text, i| {
        write!(text, " a{i}=''").unwrap();
        text
    });
    let attributes = format!("<r{attributes}/>");
    assert_eq!(
        error(attributes.as_bytes()),
        XmlError::Limit("nodes and attributes")
    );
}

#[test]
fn a_file_over_64_mib_is_refused() {
    let mut most = b"<r/>".to_vec();
    most.resize(64 << 20, b' ');
    assert!(Document::open(&most).is_ok());
    let mut xml = b"<r>".to_vec();
    xml.resize((64 << 20) + 1 - 4, b'x');
    xml.extend_from_slice(b"</r>");
    assert_eq!(error(&xml), XmlError::Limit("file size"));
}

fn seeds() -> Vec<Vec<u8>> {
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<!-- c --><?pi d?>
<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#" Id="s" xml:lang="es">
  <ds:Object Id="o"><![CDATA[x]]>&lt;&#x41;&#65;<e a='v' b="&amp;"/></ds:Object>
</ds:Signature>"#;
    vec![
        xml.as_bytes().to_vec(),
        utf16le(&xml.replace("UTF-8", "UTF-16")),
        xml.replace("UTF-8", "ISO-8859-1").into_bytes(),
    ]
}

fn change() -> impl Strategy<Value = (Index, Vec<u8>, usize)> {
    let text = prop::sample::select(vec![
        "<",
        ">",
        "/>",
        "</",
        "<a>",
        "</a>",
        "&",
        ";",
        "&#",
        "&#x",
        "'",
        "\"",
        "=",
        ":",
        "xmlns",
        "xmlns:p='urn:p'",
        "p:",
        "<!--",
        "-->",
        "<?",
        "?>",
        "<![CDATA[",
        "]]>",
        "<!DOCTYPE",
        "\r",
        "\0",
        "\u{FEFF}",
        "\u{F1}",
        "\u{D7FF}",
    ]);
    (
        any::<Index>(),
        text.prop_map(|t| t.as_bytes().to_vec()),
        0..8usize,
    )
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2_000))]

    #[test]
    fn mutated_xml_is_refused_or_opened_and_never_panics(
        seed in prop::sample::select(seeds()),
        changes in prop::collection::vec(change(), 1..6),
        byte in any::<(Index, u8)>(),
    ) {
        let mut bytes = seed;
        for (at, insert, remove) in changes {
            let at = at.index(bytes.len());
            let end = bytes.len().min(at + remove);
            drop(bytes.splice(at..end, insert));
        }
        let at = byte.0.index(bytes.len());
        bytes[at] = byte.1;
        if let Ok(document) = Document::open(&bytes) {
            let _ = document.repeated_ids();
        }
    }

    #[test]
    fn arbitrary_bytes_never_panic(bytes in prop::collection::vec(any::<u8>(), 0..64)) {
        let _ = Document::open(&bytes);
    }
}
