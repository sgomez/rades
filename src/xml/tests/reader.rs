//! The reader: what it accepts, what it refuses, and the spans it keeps.

use super::parse;
use crate::xml::{Document, Encoding, Kind, MAX_DEPTH, XmlError};

fn refused(xml: &[u8]) -> XmlError {
    Document::parse(xml).expect_err(&String::from_utf8_lossy(xml))
}

fn malformed(xml: &str) {
    assert!(
        matches!(refused(xml.as_bytes()), XmlError::Malformed { .. }),
        "{xml}"
    );
}

#[test]
fn keeps_the_spans_of_tags_and_nodes() {
    let xml = "<?xml version=\"1.0\"?>\n<r a='1'><e>text</e><f/></r>";
    let doc = parse(xml);
    let root = doc.root();
    let r = doc.element(root).unwrap();
    assert_eq!(&xml[r.start_tag.clone()], "<r a='1'>");
    assert_eq!(&xml[r.end_tag.clone().unwrap()], "</r>");
    let [e, f] = doc.children(root) else { panic!() };
    assert_eq!(doc.source(*e), b"<e>text</e>");
    assert_eq!(doc.source(*f), b"<f/>");
    assert!(doc.element(*f).unwrap().end_tag.is_none());
    assert_eq!(doc.text(root), "text");
}

#[test]
fn keeps_comments_pis_and_cdata() {
    let doc = parse("<!--a--><?p d?><r><![CDATA[<x>]]><!--b--><?q?></r>");
    let kinds: Vec<_> = doc
        .descendants(Document::document_node())
        .map(|n| doc.node(n).kind.clone())
        .collect();
    assert!(matches!(&kinds[1], Kind::Comment(c) if c == "a"));
    assert!(matches!(&kinds[2], Kind::Pi { target, data } if target == "p" && data == "d"));
    assert!(matches!(&kinds[4], Kind::Text(t) if t == "<x>"));
    assert!(matches!(&kinds[6], Kind::Pi { target, data } if target == "q" && data.is_empty()));
}

#[test]
fn encodings() {
    assert_eq!(*parse("\u{FEFF}<r/>").encoding(), Encoding::Utf8);
    let latin = Document::parse(b"<?xml version='1.0' encoding='iso-8859-1'?><r>\xE9</r>").unwrap();
    assert_eq!(latin.text(latin.root()), "\u{E9}");
    let ascii = Document::parse(b"<?xml version='1.0' encoding='windows-1252'?><r>e</r>").unwrap();
    assert_eq!(*ascii.encoding(), Encoding::Ascii("windows-1252".into()));
    for xml in [
        &b"<?xml version='1.0' encoding='windows-1252'?><r>\xE9</r>"[..],
        b"\xEF\xBB\xBF<?xml version='1.0' encoding='ISO-8859-1'?><r/>",
        b"\xFF\xFE<\x00r\x00/\x00>\x00",
        b"<?xml version='1.0' encoding='UTF-16'?><r/>",
        b"<r>\xE9</r>",
    ] {
        assert!(matches!(refused(xml), XmlError::Encoding(_)), "{xml:?}");
    }
}

#[test]
fn refuses_doctype_and_xml_1_1() {
    assert_eq!(refused(b"<!DOCTYPE r><r/>"), XmlError::Doctype);
    assert_eq!(
        refused(b"<?xml version='1.0'?><!DOCTYPE r [<!ENTITY e 'x'>]><r>&e;</r>"),
        XmlError::Doctype
    );
    assert_eq!(
        refused(b"<?xml version='1.1'?><r/>"),
        XmlError::Version("1.1".into())
    );
}

#[test]
fn refuses_malformed_input() {
    for xml in [
        "",
        "text",
        "<r>",
        "<r></s>",
        "<r/><s/>",
        "<r/>text",
        "<r>]]></r>",
        "<r><!-- a -- b --></r>",
        "<r><!-- a ---></r>",
        "<r>&nbsp;</r>",
        "<r>&#0;</r>",
        "<r>&#x110000;</r>",
        "<r>&amp</r>",
        "<r a='1' a='2'/>",
        "<r a='<'/>",
        "<r a=1/>",
        "<r a='1'b='2'/>",
        "<r>\u{1}</r>",
        "<r><?xml version='1.0'?></r>",
        "<r><?a:b?></r>",
        "<a:b:c xmlns:a='u:a'/>",
        "<r xmlns:p='u:1' xmlns:q='u:1' p:x='1' q:x='2'/>",
        "<r xmlns:p=''/>",
        "<?xml version='1.0' standalone='maybe'?><r/>",
        " <?xml version='1.0'?><r/>",
    ] {
        malformed(xml);
    }
}

#[test]
fn resolves_namespaces() {
    let doc = parse(
        "<r xmlns='u:d' xmlns:p='u:p'><p:a p:x='1' y='2'><b xmlns=''><p:c xmlns:p='u:q'/></b></p:a></r>",
    );
    let names: Vec<_> = doc
        .descendants(doc.root())
        .filter_map(|n| doc.element(n))
        .map(|e| (e.local.as_str(), e.namespace.as_deref()))
        .collect();
    assert_eq!(
        names,
        [
            ("r", Some("u:d")),
            ("a", Some("u:p")),
            ("b", None),
            ("c", Some("u:q"))
        ]
    );
    let a = doc.element(doc.children(doc.root())[0]).unwrap();
    assert_eq!(a.attribute(Some("u:p"), "x"), Some("1"));
    assert_eq!(a.attribute(None, "y"), Some("2"));
    let c = doc.descendants(doc.root()).last().unwrap();
    let scope: Vec<_> = doc.namespaces(c).into_iter().collect();
    assert_eq!(scope, [("p".to_owned(), "u:q".to_owned())]);
}

#[test]
fn refuses_unbound_relative_and_reserved_namespaces() {
    assert_eq!(refused(b"<p:r/>"), XmlError::UnboundPrefix("p".into()));
    assert_eq!(
        refused(b"<r p:a='1'/>"),
        XmlError::UnboundPrefix("p".into())
    );
    assert_eq!(
        refused(b"<r><p:a xmlns:p='u:p'/><p:b/></r>"),
        XmlError::UnboundPrefix("p".into())
    );
    assert_eq!(
        refused(b"<r xmlns='relative'/>"),
        XmlError::RelativeNamespace("relative".into())
    );
    assert_eq!(
        refused(b"<r xmlns:p='../p'/>"),
        XmlError::RelativeNamespace("../p".into())
    );
    for xml in [
        &b"<r xmlns:xml='u:x'/>"[..],
        b"<r xmlns:p='http://www.w3.org/XML/1998/namespace'/>",
        b"<r xmlns:xmlns='u:x'/>",
        b"<xmlns:r/>",
    ] {
        assert!(
            matches!(refused(xml), XmlError::ReservedNamespace(_)),
            "{xml:?}"
        );
    }
    parse("<r xmlns:xml='http://www.w3.org/XML/1998/namespace' xml:lang='es'/>");
}

#[test]
fn normalizes_attributes_and_line_ends() {
    let doc = parse("<r a='x\ty\r\nz&#9;&#10;&#13;w &lt;&amp;'>a\r\nb\rc</r>");
    let r = doc.element(doc.root()).unwrap();
    assert_eq!(r.attribute(None, "a"), Some("x y z\t\n\rw <&"));
    assert_eq!(doc.text(doc.root()), "a\nb\nc");
}

#[test]
fn finds_elements_by_identifier() {
    let doc = parse(
        "<r><a Id='1'/><b ID='2'/><c id='3' Id='3'/><d xml:id='4'/><e Id='5'/><f id='5'/></r>",
    );
    for (id, local) in [("1", "a"), ("2", "b"), ("3", "c"), ("4", "d")] {
        assert_eq!(doc.element(doc.find_id(id).unwrap()).unwrap().local, local);
    }
    assert_eq!(doc.find_id("5"), Err(XmlError::RepeatedId("5".into())));
    assert_eq!(doc.find_id("6"), Err(XmlError::MissingId("6".into())));
}

#[test]
fn limits_depth() {
    let nested = |n: usize| format!("{}{}", "<a>".repeat(n), "</a>".repeat(n));
    parse(&nested(MAX_DEPTH));
    assert_eq!(
        refused(nested(MAX_DEPTH + 1).as_bytes()),
        XmlError::Limit("element depth")
    );
}
