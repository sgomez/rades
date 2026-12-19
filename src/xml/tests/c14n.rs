//! Our own cases: subtrees, excluded subtrees, `InclusiveNamespaces`, inherited `xml:` attributes.

use super::{METHODS, find, output, parse, subtree, whole};
use crate::xml::base;
use crate::xml::c14n::{Canonicalization, Method, NodeSet};

const NESTED: &str = "<r xmlns=\"urn:d\" xmlns:a=\"urn:a\" xmlns:u=\"urn:u\"><!--c--><s:S xmlns:s=\"urn:s\" Id=\"t\"><s:c a:attr=\"1\"/><d/></s:S></r>";

/// Every `xml:` attribute on the root, `xml:base` on the apex too, and a comment inside it.
const XML_ATTRIBUTES: &str = "<r xml:lang=\"es\" xml:space=\"preserve\" xml:base=\"http://x/y/\" xml:id=\"r1\" xml:foo=\"f\"><a xml:base=\"z/\" Id=\"t\"><b/><!--c--></a></r>";

#[test]
fn inclusive_methods_copy_every_namespace_in_scope_to_the_apex() {
    let expected = "<s:S xmlns=\"urn:d\" xmlns:a=\"urn:a\" xmlns:s=\"urn:s\" xmlns:u=\"urn:u\" Id=\"t\"><s:c a:attr=\"1\"></s:c><d></d></s:S>";
    for method in [Method::Inclusive10, Method::Inclusive11] {
        assert_eq!(
            subtree(NESTED, "t", &Canonicalization::new(method, false)),
            expected
        );
    }
}

#[test]
fn exclusive_declares_what_is_used_where_it_is_used() {
    assert_eq!(
        subtree(
            NESTED,
            "t",
            &Canonicalization::new(Method::Exclusive, false)
        ),
        "<s:S xmlns:s=\"urn:s\" Id=\"t\"><s:c xmlns:a=\"urn:a\" a:attr=\"1\"></s:c><d xmlns=\"urn:d\"></d></s:S>"
    );
    let mut listed = Canonicalization::new(Method::Exclusive, false);
    listed.inclusive_prefixes = vec!["#default".into(), "u".into(), "absent".into()];
    assert_eq!(
        subtree(NESTED, "t", &listed),
        "<s:S xmlns=\"urn:d\" xmlns:s=\"urn:s\" xmlns:u=\"urn:u\" Id=\"t\"><s:c xmlns:a=\"urn:a\" a:attr=\"1\"></s:c><d></d></s:S>"
    );
}

#[test]
fn c14n_1_0_inherits_every_xml_attribute_the_apex_lacks() {
    for comments in [false, true] {
        let comment = if comments { "<!--c-->" } else { "" };
        assert_eq!(
            subtree(
                XML_ATTRIBUTES,
                "t",
                &Canonicalization::new(Method::Inclusive10, comments)
            ),
            format!(
                "<a Id=\"t\" xml:base=\"z/\" xml:foo=\"f\" xml:id=\"r1\" xml:lang=\"es\" xml:space=\"preserve\"><b></b>{comment}</a>"
            )
        );
    }
}

#[test]
fn c14n_1_1_inherits_lang_and_space_and_joins_base() {
    for comments in [false, true] {
        let comment = if comments { "<!--c-->" } else { "" };
        assert_eq!(
            subtree(
                XML_ATTRIBUTES,
                "t",
                &Canonicalization::new(Method::Inclusive11, comments)
            ),
            format!(
                "<a Id=\"t\" xml:base=\"http://x/y/z/\" xml:lang=\"es\" xml:space=\"preserve\"><b></b>{comment}</a>"
            )
        );
    }
}

#[test]
fn c14n_1_1_adds_the_base_of_ancestors_to_an_apex_without_one() {
    assert_eq!(
        subtree(
            "<r xml:base=\"http://x/y/\"><s xml:base=\"z/\"><a Id=\"t\"/></s></r>",
            "t",
            &Canonicalization::new(Method::Inclusive11, false)
        ),
        "<a Id=\"t\" xml:base=\"http://x/y/z/\"></a>"
    );
}

#[test]
fn exclusive_inherits_no_xml_attribute() {
    for comments in [false, true] {
        let comment = if comments { "<!--c-->" } else { "" };
        assert_eq!(
            subtree(
                XML_ATTRIBUTES,
                "t",
                &Canonicalization::new(Method::Exclusive, comments)
            ),
            format!("<a Id=\"t\" xml:base=\"z/\"><b></b>{comment}</a>")
        );
    }
}

#[test]
fn a_whole_document_inherits_nothing() {
    for method in METHODS {
        assert_eq!(
            whole(XML_ATTRIBUTES, method, false),
            "<r xml:base=\"http://x/y/\" xml:foo=\"f\" xml:id=\"r1\" xml:lang=\"es\" xml:space=\"preserve\"><a Id=\"t\" xml:base=\"z/\"><b></b></a></r>"
        );
    }
}

#[test]
fn undeclares_the_default_namespace_only_against_an_output_ancestor() {
    let xml = "<r xmlns=\"urn:d\"><e xmlns=\"\" Id=\"e\"><f/></e></r>";
    for method in METHODS {
        assert_eq!(
            whole(xml, method, false),
            "<r xmlns=\"urn:d\"><e xmlns=\"\" Id=\"e\"><f></f></e></r>"
        );
        assert_eq!(
            subtree(xml, "e", &Canonicalization::new(method, false)),
            "<e Id=\"e\"><f></f></e>"
        );
    }
}

#[test]
fn comments_follow_the_set_and_the_method() {
    let doc = parse(NESTED);
    for method in METHODS {
        let with = Canonicalization::new(method, true);
        assert!(output(&doc, &NodeSet::document(), &with).contains("<!--c-->"));
        let set = NodeSet {
            comments: false,
            ..NodeSet::document()
        };
        assert!(!output(&doc, &set, &with).contains("<!--c-->"));
        let without = Canonicalization::new(method, false);
        assert!(!output(&doc, &NodeSet::document(), &without).contains("<!--c-->"));
    }
}

#[test]
fn leaves_out_excluded_subtrees() {
    let xml = "<r><a/><ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\" Id=\"s\"><x Id=\"x\"/></ds:Signature><b>t</b></r>";
    let doc = parse(xml);
    let signature = find(&doc, "s");
    for method in METHODS {
        let c14n = Canonicalization::new(method, false);
        let set = NodeSet::document().without([signature]);
        assert_eq!(output(&doc, &set, &c14n), "<r><a></a><b>t</b></r>");
        let inside = NodeSet::subtree(find(&doc, "x")).without([signature]);
        assert_eq!(output(&doc, &inside, &c14n), "");
    }
}

#[test]
fn escapes_text_and_attributes() {
    let xml = "<r a=\"&quot;&amp;&lt;>&#9;&#10;&#13;\">&amp;&lt;&gt;\"&#13;\t</r>";
    for method in METHODS {
        assert_eq!(
            whole(xml, method, false),
            "<r a=\"&quot;&amp;&lt;>&#x9;&#xA;&#xD;\">&amp;&lt;&gt;\"&#xD;\t</r>"
        );
    }
}

#[test]
fn identifies_the_six_by_uri() {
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
    assert_eq!(base::join("..", &base::join("..", "x")), "../../x");
    assert_eq!(base::join("http://a/b/c/", "../d"), "http://a/b/d");
    assert_eq!(base::join("http://a/b/c", "//e/f"), "http://e/f");
    assert_eq!(base::join("http://a/b/c?q", ""), "http://a/b/c?q");
    assert_eq!(base::join("http://a/b/c", ":d"), "http://a/b/:d");
    assert_eq!(base::join("http://a/b/c", "d/e:f"), "http://a/b/d/e:f");
}
