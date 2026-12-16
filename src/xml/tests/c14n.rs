//! Our own cases: subtrees, excluded subtrees, `PrefixList`, `xml:` inheritance, inserted nodes.

use super::{c14n, parse, subtree, whole};
use crate::xml::{Canonicalization, DSIG, Method, NodeSet, Position, base};

const NESTED: &str = "<r xmlns=\"urn:d\" xmlns:a=\"urn:a\" xmlns:u=\"urn:u\" xml:lang=\"es\" xml:id=\"r1\" xml:base=\"http://x/y/\" xml:space=\"preserve\"><!--c--><s:S xmlns:s=\"urn:s\" Id=\"t\"><s:c a:attr=\"1\"/><d/></s:S></r>";

#[test]
fn inclusive_1_0_copies_namespaces_and_every_xml_attribute() {
    assert_eq!(
        subtree(NESTED, "t", &c14n(Method::Inclusive10, false)),
        "<s:S xmlns=\"urn:d\" xmlns:a=\"urn:a\" xmlns:s=\"urn:s\" xmlns:u=\"urn:u\" Id=\"t\" xml:base=\"http://x/y/\" xml:id=\"r1\" xml:lang=\"es\" xml:space=\"preserve\"><s:c a:attr=\"1\"></s:c><d></d></s:S>"
    );
}

#[test]
fn inclusive_1_1_leaves_xml_id_out() {
    assert_eq!(
        subtree(NESTED, "t", &c14n(Method::Inclusive11, false)),
        "<s:S xmlns=\"urn:d\" xmlns:a=\"urn:a\" xmlns:s=\"urn:s\" xmlns:u=\"urn:u\" Id=\"t\" xml:base=\"http://x/y/\" xml:lang=\"es\" xml:space=\"preserve\"><s:c a:attr=\"1\"></s:c><d></d></s:S>"
    );
}

#[test]
fn exclusive_declares_what_is_used_where_it_is_used() {
    assert_eq!(
        subtree(NESTED, "t", &c14n(Method::Exclusive, false)),
        "<s:S xmlns:s=\"urn:s\" Id=\"t\"><s:c xmlns:a=\"urn:a\" a:attr=\"1\"></s:c><d xmlns=\"urn:d\"></d></s:S>"
    );
    let mut listed = c14n(Method::Exclusive, false);
    listed.inclusive_prefixes = vec!["#default".into(), "u".into(), "absent".into()];
    assert_eq!(
        subtree(NESTED, "t", &listed),
        "<s:S xmlns=\"urn:d\" xmlns:s=\"urn:s\" xmlns:u=\"urn:u\" Id=\"t\"><s:c xmlns:a=\"urn:a\" a:attr=\"1\"></s:c><d></d></s:S>"
    );
}

#[test]
fn undeclares_the_default_namespace_only_against_an_output_ancestor() {
    let xml = "<r xmlns=\"urn:d\"><e xmlns=\"\" Id=\"e\"><f/></e></r>";
    assert_eq!(
        whole(xml, Method::Inclusive10, false),
        "<r xmlns=\"urn:d\"><e xmlns=\"\" Id=\"e\"><f></f></e></r>"
    );
    for method in [Method::Inclusive10, Method::Inclusive11, Method::Exclusive] {
        assert_eq!(
            subtree(xml, "e", &c14n(method, false)),
            "<e Id=\"e\"><f></f></e>"
        );
    }
    assert_eq!(
        whole(xml, Method::Exclusive, false),
        "<r xmlns=\"urn:d\"><e xmlns=\"\" Id=\"e\"><f></f></e></r>"
    );
}

#[test]
fn comments_follow_the_set_and_the_method() {
    let doc = parse(NESTED);
    let with = c14n(Method::Exclusive, true);
    let all = String::from_utf8(doc.canonicalize(&NodeSet::document(), &with)).unwrap();
    assert!(all.contains("<!--c-->"));
    let set = NodeSet {
        comments: false,
        ..NodeSet::document()
    };
    let none = String::from_utf8(doc.canonicalize(&set, &with)).unwrap();
    assert!(!none.contains("<!--c-->"));
}

#[test]
fn leaves_out_excluded_subtrees() {
    let xml = "<r><a/><ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><x/></ds:Signature><b>t</b></r>";
    let doc = parse(xml);
    let signature = doc.children(doc.root())[1];
    let set = NodeSet::document().without([signature]);
    let out = doc.canonicalize(&set, &c14n(Method::Inclusive11, false));
    assert_eq!(out, b"<r><a></a><b>t</b></r>");
    let inside = NodeSet::subtree(doc.children(signature)[0]).without([signature]);
    let empty = doc.canonicalize(&inside, &c14n(Method::Inclusive11, false));
    assert_eq!(empty, b"");
}

#[test]
fn escapes_text_and_attributes() {
    let xml = "<r a=\"&quot;&amp;&lt;>&#9;&#10;&#13;\">&amp;&lt;&gt;\"&#13;</r>";
    assert_eq!(
        whole(xml, Method::Inclusive10, false),
        "<r a=\"&quot;&amp;&lt;>&#x9;&#xA;&#xD;\">&amp;&lt;&gt;\"&#xD;</r>"
    );
}

#[test]
fn identifies_methods_by_uri() {
    for uri in [
        "http://www.w3.org/TR/2001/REC-xml-c14n-20010315",
        "http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments",
        "http://www.w3.org/2006/12/xml-c14n11",
        "http://www.w3.org/2006/12/xml-c14n11#WithComments",
        "http://www.w3.org/2001/10/xml-exc-c14n#",
        "http://www.w3.org/2001/10/xml-exc-c14n#WithComments",
    ] {
        assert_eq!(Canonicalization::from_uri(uri).unwrap().uri(), uri);
    }
    assert!(Canonicalization::from_uri("http://www.w3.org/2006/12/xmlc14n11#").is_none());
}

#[test]
fn joins_xml_base_as_c14n_1_1_says() {
    assert_eq!(base::join("abc/", "../"), "");
    assert_eq!(base::join("../", "../"), "../../");
    assert_eq!(base::join("..", ".."), "../../");
    assert_eq!(base::join("..", base::join("..", "x").as_str()), "../../x");
    assert_eq!(base::join("http://a/b/c/", "../d"), "http://a/b/d");
    assert_eq!(base::join("http://a/b/c", "//e/f"), "http://e/f");
    assert_eq!(base::join("http://a/b/c?q", ""), "http://a/b/c?q");
}

#[test]
fn canonicalizes_a_node_at_its_final_place() {
    let doc = parse("<r xmlns=\"urn:d\" xml:lang=\"es\"><a/></r>");
    let signed_info =
        format!("<ds:SignedInfo xmlns:ds=\"{DSIG}\" Id=\"si\"><ds:X/></ds:SignedInfo>");
    let at = Position::LastChild(doc.root());
    let inclusive = doc
        .canonicalize_inserted(at, &signed_info, "si", &c14n(Method::Inclusive11, false))
        .unwrap();
    assert_eq!(
        String::from_utf8(inclusive).unwrap(),
        format!(
            "<ds:SignedInfo xmlns=\"urn:d\" xmlns:ds=\"{DSIG}\" Id=\"si\" xml:lang=\"es\"><ds:X></ds:X></ds:SignedInfo>"
        )
    );
    let exclusive = doc
        .canonicalize_inserted(at, &signed_info, "si", &c14n(Method::Exclusive, false))
        .unwrap();
    assert_eq!(
        String::from_utf8(exclusive).unwrap(),
        format!("<ds:SignedInfo xmlns:ds=\"{DSIG}\" Id=\"si\"><ds:X></ds:X></ds:SignedInfo>")
    );
}
