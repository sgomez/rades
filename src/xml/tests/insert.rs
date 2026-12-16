//! Insertion keeps every other byte.

use super::parse;
use crate::xml::{Document, Position, XmlError};

fn inserted(xml: &str, edits: impl Fn(&Document) -> Vec<(Position, &'static str)>) -> String {
    let doc = parse(xml);
    String::from_utf8(doc.insert(&edits(&doc)).unwrap()).unwrap()
}

#[test]
fn inserts_as_last_and_first_child() {
    let xml = "<?xml version=\"1.0\"?>\r\n<r a = '1' >\r\n <x/>\r\n</r>\r\n";
    assert_eq!(
        inserted(xml, |d| vec![
            (Position::LastChild(d.root()), "<S/>"),
            (Position::FirstChild(d.root()), "<F/>")
        ]),
        "<?xml version=\"1.0\"?>\r\n<r a = '1' ><F/>\r\n <x/>\r\n<S/></r>\r\n"
    );
}

#[test]
fn inserts_before_and_after_a_node() {
    let xml = "<r><x>1</x><y/></r>";
    assert_eq!(
        inserted(xml, |d| {
            let x = d.children(d.root())[0];
            vec![
                (Position::After(x), "<a/>"),
                (Position::Before(x), "<b/>"),
                (Position::After(x), "<c/>"),
            ]
        }),
        "<r><b/><x>1</x><a/><c/><y/></r>"
    );
}

#[test]
fn opens_an_empty_element() {
    assert_eq!(
        inserted("<r/>", |d| vec![(Position::LastChild(d.root()), "<S/>")]),
        "<r><S/></r>"
    );
    assert_eq!(
        inserted("<!--c--><p:r xmlns:p=\"u:p\" a=\"1\" />\n", |d| vec![
            (Position::LastChild(d.root()), "<L/>"),
            (Position::FirstChild(d.root()), "<F/>"),
        ]),
        "<!--c--><p:r xmlns:p=\"u:p\" a=\"1\" ><F/><L/></p:r>\n"
    );
    assert_eq!(
        inserted("<r><e/></r>", |d| vec![(
            Position::FirstChild(d.children(d.root())[0]),
            "t"
        )]),
        "<r><e>t</e></r>"
    );
}

#[test]
fn writes_in_the_document_encoding() {
    let doc =
        Document::parse(b"<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><r>\xE9</r>").unwrap();
    let out = doc
        .insert(&[(Position::LastChild(doc.root()), "<s>\u{E9}\u{20AC}</s>")])
        .unwrap();
    assert_eq!(
        out,
        b"<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><r>\xE9<s>\xE9&#x20AC;</s></r>"
    );
}

#[test]
fn refuses_children_of_a_non_element() {
    let doc = parse("<r>t</r>");
    let text = doc.children(doc.root())[0];
    assert!(matches!(
        doc.insert(&[(Position::LastChild(text), "x")]),
        Err(XmlError::Position(_))
    ));
    assert!(matches!(
        doc.insert(&[(Position::After(Document::document_node()), "x")]),
        Err(XmlError::Position(_))
    ));
}
