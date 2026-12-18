//! Opening an XML: the encodings it is read in and the facts it reports.

use rades::xades::Document;

fn utf16(text: &str, big_endian: bool) -> Vec<u8> {
    let units = std::iter::once(0xFEFF).chain(text.encode_utf16());
    units
        .flat_map(|unit| {
            if big_endian {
                unit.to_be_bytes()
            } else {
                unit.to_le_bytes()
            }
        })
        .collect()
}

#[test]
fn repeated_id_values_are_reported_not_refused() {
    let xml = br#"<r Id="a"><b Id="b"/><c id="a"/><d xml:id="c" ID="c"/><e wsu:Id="b" xmlns:wsu="urn:wsu"/></r>"#;
    let document = Document::open(xml).unwrap();
    assert_eq!(document.repeated_ids(), ["a", "b"]);
}

#[test]
fn a_document_without_repeated_ids_reports_none() {
    let document = Document::open(br#"<r Id="a"><b Id="b"/></r>"#).unwrap();
    assert_eq!(document.repeated_ids(), Vec::<&str>::new());
}

#[test]
fn every_supported_encoding_opens() {
    let body = "<r Id=\"\u{F1}\u{20AC}\"><a Id=\"\u{F1}\u{20AC}\"/></r>";
    let declared = |label: &str| format!("<?xml version=\"1.0\" encoding=\"{label}\"?>\n{body}");
    let latin1 = |text: &str| -> Vec<u8> {
        text.replace('\u{20AC}', "&#x20AC;")
            .chars()
            .map(|c| u8::try_from(u32::from(c)).unwrap())
            .collect()
    };
    let ascii = |text: &str| -> Vec<u8> {
        text.replace('\u{F1}', "&#241;")
            .replace('\u{20AC}', "&#8364;")
            .into_bytes()
    };
    let cases: [(&str, Vec<u8>); 10] = [
        ("utf-8 undeclared", body.as_bytes().to_vec()),
        ("utf-8 declared", declared("UTF-8").into_bytes()),
        (
            "utf-8 with a mark",
            [b"\xEF\xBB\xBF", body.as_bytes()].concat(),
        ),
        ("utf-16 big-endian", utf16(&declared("UTF-16"), true)),
        ("utf-16 little-endian", utf16(&declared("UTF-16"), false)),
        ("utf-16le declared", utf16(&declared("UTF-16LE"), false)),
        ("utf-16 undeclared", utf16(body, true)),
        ("iso-8859-1", latin1(&declared("ISO-8859-1"))),
        ("latin1", latin1(&declared("latin1"))),
        ("us-ascii", ascii(&declared("US-ASCII"))),
    ];
    for (name, bytes) in cases {
        let document = Document::open(&bytes).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(document.repeated_ids(), ["\u{F1}\u{20AC}"], "{name}");
    }
}

#[test]
fn attribute_values_are_normalized_before_they_are_compared() {
    let xml = b"<r Id=\"a\r\nb\"><x Id=\"a b\"/><y Id=\"a&#10;b\"/><z Id=\"a&#x0A;b\"/></r>";
    let document = Document::open(xml).unwrap();
    assert_eq!(document.repeated_ids(), ["a b", "a\nb"]);
}

#[test]
fn comments_processing_instructions_and_cdata_open() {
    let xml = br#"<?xml version='1.0' standalone='yes'?>
<!-- before --><?pi data?>
<p:r xmlns:p="urn:p" xmlns="http://example.com/d" p:a="&lt;&amp;&gt;&apos;&quot;">
  <![CDATA[<not markup>]]><!----><?empty?><x xmlns=""/>
</p:r>
<!-- after -->
"#;
    assert!(Document::open(xml).is_ok());
}
