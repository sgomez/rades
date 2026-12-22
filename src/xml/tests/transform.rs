//! What a same-document reference covers, through the transforms rades evaluates.

use super::{find, parse};
use crate::xml::transform::Unevaluable;

const DSIG: &str = "http://www.w3.org/2000/09/xmldsig#";
const ENVELOPED: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
const XPATH: &str = "http://www.w3.org/TR/1999/REC-xpath-19991116";
const FILTER2: &str = "http://www.w3.org/2002/06/xmldsig-filter2";

/// A document with a signature `s` holding the reference `ref`, and another signature `t`, under
/// `b`, whose prefix is not `ds`.
fn document(uri: &str, transforms: &str) -> String {
    format!(
        "<r xmlns=\"urn:r\" xmlns:p=\"urn:p\"><a Id=\"a\">text<!--c--></a>\
         <b><x:Signature xmlns:x=\"{DSIG}\" Id=\"t\"></x:Signature></b>\
         <ds:Signature xmlns:ds=\"{DSIG}\" Id=\"s\"><ds:SignedInfo>\
         <ds:Reference Id=\"ref\" {uri}><ds:Transforms>{transforms}</ds:Transforms></ds:Reference>\
         </ds:SignedInfo><ds:Object Id=\"obj\">aGVs\nbG8=</ds:Object></ds:Signature></r>"
    )
}

fn transform(algorithm: &str) -> String {
    format!("<ds:Transform Algorithm=\"{algorithm}\"/>")
}

fn xpath(expression: &str) -> String {
    format!("<ds:Transform Algorithm=\"{XPATH}\"><ds:XPath>{expression}</ds:XPath></ds:Transform>")
}

fn filter2(steps: &[(&str, &str)]) -> String {
    let steps: Vec<String> = steps
        .iter()
        .map(|(filter, expression)| {
            format!("<f:XPath xmlns:f=\"{FILTER2}\" Filter=\"{filter}\">{expression}</f:XPath>")
        })
        .collect();
    format!(
        "<ds:Transform Algorithm=\"{FILTER2}\">{}</ds:Transform>",
        steps.concat()
    )
}

fn evaluate(xml: &str) -> Result<String, Unevaluable> {
    let doc = parse(xml);
    doc.reference_output(find(&doc, "ref"))
        .map(|octets| String::from_utf8(octets).expect("utf-8"))
}

const WITHOUT_S: &str = "<r xmlns=\"urn:r\" xmlns:p=\"urn:p\"><a Id=\"a\">text</a><b><x:Signature xmlns:x=\"http://www.w3.org/2000/09/xmldsig#\" Id=\"t\"></x:Signature></b></r>";
const WITHOUT_SIGNATURES: &str =
    "<r xmlns=\"urn:r\" xmlns:p=\"urn:p\"><a Id=\"a\">text</a><b></b></r>";
const A: &str = "<a xmlns=\"urn:r\" xmlns:p=\"urn:p\" Id=\"a\">text</a>";

#[test]
fn enveloped_signature_leaves_out_the_signature_that_holds_it() {
    assert_eq!(
        evaluate(&document("URI=\"\"", &transform(ENVELOPED))),
        Ok(WITHOUT_S.into())
    );
}

#[test]
fn a_node_set_left_at_the_end_goes_through_c14n_10_without_comments() {
    assert_eq!(evaluate(&document("URI=\"#a\"", "")), Ok(A.into()));
}

#[test]
fn only_xpointer_keeps_comments_for_a_canonicalization_with_comments() {
    let with_comments = transform("http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments");
    assert_eq!(
        evaluate(&document("URI=\"#xpointer(id('a'))\"", &with_comments)),
        Ok("<a xmlns=\"urn:r\" xmlns:p=\"urn:p\" Id=\"a\">text<!--c--></a>".into())
    );
    assert_eq!(
        evaluate(&document("URI=\"#a\"", &with_comments)),
        Ok(A.into())
    );
    let enveloped = [transform(ENVELOPED), with_comments].concat();
    assert_eq!(
        evaluate(&document("URI=\"\"", &enveloped)),
        Ok(WITHOUT_S.into())
    );
}

#[test]
fn exclusive_canonicalization_reads_its_inclusive_namespaces() {
    let exclusive = "http://www.w3.org/2001/10/xml-exc-c14n#";
    assert_eq!(
        evaluate(&document("URI=\"#a\"", &transform(exclusive))),
        Ok("<a xmlns=\"urn:r\" Id=\"a\">text</a>".into())
    );
    let listed = format!(
        "<ds:Transform Algorithm=\"{exclusive}\"><e:InclusiveNamespaces xmlns:e=\"{exclusive}\" PrefixList=\"p\"/></ds:Transform>"
    );
    assert_eq!(evaluate(&document("URI=\"#a\"", &listed)), Ok(A.into()));
}

#[test]
fn base64_decodes_the_text_of_its_target() {
    assert_eq!(
        evaluate(&document(
            "URI=\"#obj\"",
            &transform("http://www.w3.org/2000/09/xmldsig#base64")
        )),
        Ok("hello".into())
    );
}

#[test]
fn autofirmas_xpath_leaves_out_every_signature() {
    assert_eq!(
        evaluate(&document(
            "URI=\"\"",
            &xpath("not(ancestor-or-self::ds:Signature)")
        )),
        Ok(WITHOUT_SIGNATURES.into())
    );
}

#[test]
fn filter2_subtracting_every_signature_leaves_them_out() {
    assert_eq!(
        evaluate(&document(
            "URI=\"\"",
            &filter2(&[("subtract", " /descendant::ds:Signature ")])
        )),
        Ok(WITHOUT_SIGNATURES.into())
    );
}

#[test]
fn filter2_subtracting_the_roots_signatures_keeps_the_others() {
    assert_eq!(
        evaluate(&document(
            "URI=\"\"",
            &filter2(&[("subtract", "/*/ds:Signature")])
        )),
        Ok(WITHOUT_S.into())
    );
}

#[test]
fn filter2_subtracting_by_name_leaves_out_only_that_name() {
    assert_eq!(
        evaluate(&document(
            "URI=\"\"",
            &filter2(&[("subtract", "/descendant::*[name()='ds:Signature']")])
        )),
        Ok(WITHOUT_S.into())
    );
}

#[test]
fn any_other_xpath_cannot_be_evaluated() {
    for transforms in [
        xpath("not(ancestor-or-self::p:Signature)"),
        xpath("ancestor-or-self::ds:Signature"),
        filter2(&[("intersect", "/descendant::ds:Signature")]),
        filter2(&[
            ("subtract", "/descendant::ds:Signature"),
            ("union", "id('a')"),
        ]),
        filter2(&[("subtract", "/descendant::*[name()='a']")]),
        filter2(&[("subtract", "/*/*[local-name()='Signature']")]),
    ] {
        assert!(
            matches!(
                evaluate(&document("URI=\"\"", &transforms)),
                Err(Unevaluable::UnknownXPath { .. })
            ),
            "{transforms}"
        );
    }
}

#[test]
fn a_style_sheet_or_unknown_transform_is_not_run() {
    let xslt = "http://www.w3.org/TR/1999/REC-xslt-19991116";
    assert_eq!(
        evaluate(&document("URI=\"\"", &transform(xslt))),
        Err(Unevaluable::UnknownTransform(xslt.into()))
    );
}

#[test]
fn a_reference_to_a_repeated_or_missing_identifier_cannot_be_evaluated() {
    let repeated = document("URI=\"#a\"", "").replace("<b>", "<b Id=\"a\">");
    assert_eq!(
        evaluate(&repeated),
        Err(Unevaluable::RepeatedId("a".into()))
    );
    assert_eq!(
        evaluate(&document("URI=\"#none\"", "")),
        Err(Unevaluable::MissingId("none".into()))
    );
}

#[test]
fn enveloped_signature_inside_its_own_signature_cannot_be_evaluated() {
    assert_eq!(
        evaluate(&document("URI=\"#obj\"", &transform(ENVELOPED))),
        Err(Unevaluable::EnvelopedInOwnSignature)
    );
}

#[test]
fn an_external_uri_is_never_fetched() {
    for uri in ["URI=\"http://example.com/a.xml\"", "URI=\"a.xml#a\"", ""] {
        assert!(
            matches!(evaluate(&document(uri, "")), Err(Unevaluable::External(_))),
            "{uri}"
        );
    }
}

#[test]
fn autofirmas_enveloped_after_a_canonicalization_is_evaluated_when_every_signature_goes() {
    let c14n = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";
    let autofirma = [
        transform(c14n),
        transform(ENVELOPED),
        xpath("not(ancestor-or-self::ds:Signature)"),
    ]
    .concat();
    assert_eq!(
        evaluate(&document("URI=\"\"", &autofirma)),
        Ok(WITHOUT_SIGNATURES.into())
    );
    let alone = [transform(c14n), transform(ENVELOPED)].concat();
    assert_eq!(
        evaluate(&document("URI=\"\"", &alone)),
        Err(Unevaluable::EnvelopedAfterOctets)
    );
}
