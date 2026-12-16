//! Same-document references and the fixed transforms.

use super::parse;
use crate::xml::{DSIG, Document, XmlError, reference_octets};

const FILTER2: &str = "http://www.w3.org/2002/06/xmldsig-filter2";

/// A document with an earlier signature nested in `a` and ours, last child of the root.
fn signed(transforms: &str, uri: &str) -> String {
    format!(
        "<r xmlns:ds=\"{DSIG}\"><!--c--><a Id=\"a\">x<ds:Signature><ds:SignatureValue>old</ds:SignatureValue></ds:Signature></a><ds:Signature Id=\"mine\"><ds:SignedInfo><ds:Reference Id=\"ref\" URI=\"{uri}\"><ds:Transforms>{transforms}</ds:Transforms></ds:Reference></ds:SignedInfo></ds:Signature></r>"
    )
}

fn transform(algorithm: &str, body: &str) -> String {
    format!("<ds:Transform Algorithm=\"{algorithm}\">{body}</ds:Transform>")
}

fn octets(xml: &str) -> Result<String, XmlError> {
    let doc = parse(xml);
    let reference = doc.find_id("ref")?;
    reference_octets(&doc, reference).map(|b| String::from_utf8(b).unwrap())
}

const NO_SIGNATURES: &str =
    "<r xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><a Id=\"a\">x</a></r>";

#[test]
fn enveloped_signature_leaves_out_only_its_own() {
    let out = octets(&signed(
        &transform("http://www.w3.org/2000/09/xmldsig#enveloped-signature", ""),
        "",
    ))
    .unwrap();
    assert!(
        out.contains("old") && !out.contains("mine") && !out.contains("<!--c-->"),
        "{out}"
    );
}

#[test]
fn filter_2_and_xpath_leave_out_every_signature() {
    let subtract = transform(
        FILTER2,
        &format!(
            "<f:XPath xmlns:f=\"{FILTER2}\" Filter=\"subtract\"> /descendant::ds:Signature </f:XPath>"
        ),
    );
    let xpath = transform(
        "http://www.w3.org/TR/1999/REC-xpath-19991116",
        &format!("<ds:XPath xmlns:sig=\"{DSIG}\">not(ancestor-or-self::sig:Signature)</ds:XPath>"),
    );
    for t in [subtract, xpath] {
        assert_eq!(octets(&signed(&t, "")).unwrap(), NO_SIGNATURES);
    }
}

#[test]
fn filter_2_by_name_leaves_out_the_elements_of_that_qualified_name() {
    let by_name = |name: &str| {
        transform(
            FILTER2,
            &format!(
                "<f:XPath xmlns:f=\"{FILTER2}\" Filter=\"subtract\">/descendant::*[name()='{name}']</f:XPath>"
            ),
        )
    };
    assert_eq!(
        octets(&signed(&by_name("ds:Signature"), "")).unwrap(),
        NO_SIGNATURES
    );
    let out = octets(&signed(&by_name("sig:Signature"), "")).unwrap();
    assert!(out.contains("old") && out.contains("mine"), "{out}");
}

#[test]
fn filter_2_over_root_children_keeps_nested_signatures() {
    let t = transform(
        FILTER2,
        &format!("<f:XPath xmlns:f=\"{FILTER2}\" Filter=\"subtract\">/*/ds:Signature</f:XPath>"),
    );
    let out = octets(&signed(&t, "")).unwrap();
    assert!(out.contains("old") && !out.contains("mine"), "{out}");
}

#[test]
fn refuses_other_expressions_and_transforms() {
    let wrong_prefix = transform(
        "http://www.w3.org/TR/1999/REC-xpath-19991116",
        "<ds:XPath xmlns:sig=\"urn:other\">not(ancestor-or-self::sig:Signature)</ds:XPath>",
    );
    let union = transform(
        FILTER2,
        &format!("<f:XPath xmlns:f=\"{FILTER2}\" Filter=\"union\">/</f:XPath>"),
    );
    let xslt = transform("http://www.w3.org/TR/1999/REC-xslt-19991116", "");
    for t in [wrong_prefix, union] {
        assert!(matches!(
            octets(&signed(&t, "")),
            Err(XmlError::UnknownTransform(_))
        ));
    }
    assert_eq!(
        octets(&signed(&xslt, "")),
        Err(XmlError::UnknownTransform(
            "http://www.w3.org/TR/1999/REC-xslt-19991116".into()
        ))
    );
}

#[test]
fn dereferences_identifiers_with_and_without_comments() {
    let c14n = |uri: &str| transform(uri, "");
    let plain = octets(&signed(
        &c14n("http://www.w3.org/2006/12/xml-c14n11#WithComments"),
        "#a",
    ))
    .unwrap();
    assert_eq!(
        plain,
        "<a xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\" Id=\"a\">x<ds:Signature><ds:SignatureValue>old</ds:SignatureValue></ds:Signature></a>"
    );
    let xml = "<r><a Id=\"a\"><!--k--></a><ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><ds:Reference Id=\"ref\" URI=\"#xpointer(id('a'))\"><ds:Transforms><ds:Transform Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#WithComments\"/></ds:Transforms></ds:Reference></ds:Signature></r>";
    assert_eq!(octets(xml).unwrap(), "<a Id=\"a\"><!--k--></a>");
    assert!(matches!(
        octets(&signed("", "other.xml")),
        Err(XmlError::UnsupportedReference(_))
    ));
    assert_eq!(
        octets(&signed("", "#nowhere")),
        Err(XmlError::MissingId("nowhere".into()))
    );
}

#[test]
fn exclusive_reads_its_prefix_list() {
    let t = transform(
        "http://www.w3.org/2001/10/xml-exc-c14n#",
        "<ec:InclusiveNamespaces xmlns:ec=\"http://www.w3.org/2001/10/xml-exc-c14n#\" PrefixList=\"ds\"/>",
    );
    let out = octets(&signed(&t, "#a")).unwrap();
    assert!(
        out.starts_with("<a xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\" Id=\"a\">"),
        "{out}"
    );
}

#[test]
fn decodes_base64() {
    let xml = format!(
        "<r><o Id=\"o\">aGVs\n bG8=</o><ds:Signature xmlns:ds=\"{DSIG}\"><ds:Reference Id=\"ref\" URI=\"#o\"><ds:Transforms>{}</ds:Transforms></ds:Reference></ds:Signature></r>",
        transform("http://www.w3.org/2000/09/xmldsig#base64", "")
    );
    assert_eq!(octets(&xml).unwrap(), "hello");
    let bad = xml.replace("aGVs", "a*Vs");
    assert_eq!(octets(&bad), Err(XmlError::Base64));
}

#[test]
fn parses_octets_again_for_a_node_set_transform() {
    let xml = format!(
        "<r><o Id=\"o\">PGEgeG1sbnM6ZHM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvMDkveG1sZHNpZyMiPjxiLz48ZHM6U2lnbmF0dXJlLz48L2E+</o><ds:Signature xmlns:ds=\"{DSIG}\"><ds:Reference Id=\"ref\" URI=\"#o\"><ds:Transforms>{}{}</ds:Transforms></ds:Reference></ds:Signature></r>",
        transform("http://www.w3.org/2000/09/xmldsig#base64", ""),
        transform(
            "http://www.w3.org/TR/1999/REC-xpath-19991116",
            "<ds:XPath>not(ancestor-or-self::ds:Signature)</ds:XPath>"
        ),
    );
    assert_eq!(
        octets(&xml).unwrap(),
        "<a xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><b></b></a>"
    );
    let doc: Document = parse(&xml);
    assert!(doc.find_id("o").is_ok());
}
