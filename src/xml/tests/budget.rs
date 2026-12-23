//! What an evaluation takes from its budget, whatever a hostile reference repeats.

use super::{NodeSet, find, parse};
use crate::xml::Unevaluable;
use crate::xml::{Budget, Canonicalization};

const DSIG: &str = "http://www.w3.org/2000/09/xmldsig#";
const C14N: &str = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";
const XPATH: &str = "http://www.w3.org/TR/1999/REC-xpath-19991116";
const FILTER2: &str = "http://www.w3.org/2002/06/xmldsig-filter2";
const TARGET: usize = 10_000;

/// A reference with `transforms` to an element of [`TARGET`] octets.
fn document(transforms: &str) -> String {
    format!(
        "<r xmlns:ds=\"{DSIG}\"><a Id=\"a\">{}</a><ds:Reference Id=\"ref\" URI=\"#a\">\
         <ds:Transforms>{transforms}</ds:Transforms></ds:Reference></r>",
        "x".repeat(TARGET)
    )
}

fn evaluate(transforms: &str, octets: usize) -> Result<Vec<u8>, Unevaluable> {
    let doc = parse(&document(transforms));
    doc.reference_output_as(
        find(&doc, "ref"),
        &Canonicalization::default(),
        &Budget::octets(octets),
    )
    .map(|output| output.octets)
}

#[test]
fn every_step_of_a_chain_takes_what_it_reads() {
    let c14n = format!("<ds:Transform Algorithm=\"{C14N}\"/>");
    let xpath = format!(
        "<ds:Transform Algorithm=\"{XPATH}\"><ds:XPath>not(ancestor-or-self::ds:Signature)\
         </ds:XPath></ds:Transform>"
    );
    let filter2 = |steps| {
        let step =
            format!("<f:XPath xmlns:f=\"{FILTER2}\" Filter=\"subtract\">/*/ds:Signature</f:XPath>");
        format!(
            "<ds:Transform Algorithm=\"{FILTER2}\">{}</ds:Transform>",
            step.repeat(steps)
        )
    };
    for chain in [c14n.repeat(20), xpath.repeat(20), filter2(20)] {
        assert_eq!(
            evaluate(&chain, 19 * TARGET),
            Err(Unevaluable::WorkLimit),
            "{chain}"
        );
        assert!(evaluate(&chain, 200 * TARGET).is_ok(), "{chain}");
    }
}

#[test]
fn a_reference_and_each_transform_over_nothing_take_something() {
    let base64 = "<ds:Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#base64\"/>";
    let xml = document(&base64.repeat(1000)).replace(&"x".repeat(TARGET), "");
    let doc = parse(&xml);
    let output = |octets| {
        let budget = Budget::octets(octets);
        doc.reference_output_as(find(&doc, "ref"), &Canonicalization::default(), &budget)
    };
    let xml = document("").replace(&"x".repeat(TARGET), "");
    let bare = parse(&xml);
    let budget = Budget::octets(1_000);
    let bare = bare.reference_output_as(find(&bare, "ref"), &Canonicalization::default(), &budget);
    assert_eq!(bare, Err(Unevaluable::WorkLimit));
    assert_eq!(output(1_000_000), Err(Unevaluable::WorkLimit));
    assert!(output(2_000_000).is_ok());
}

#[test]
fn a_target_takes_its_size_even_with_no_transform() {
    assert_eq!(evaluate("", TARGET), Err(Unevaluable::WorkLimit));
    assert!(evaluate("", 2 * TARGET).is_ok());
}

#[test]
fn the_namespaces_an_element_inherits_count_as_part_of_it() {
    let name = "n".repeat(TARGET);
    let xml = document("").replace("<r ", &format!("<r xmlns:n=\"urn:{name}\" "));
    let doc = parse(&xml);
    let budget = Budget::octets(2 * TARGET);
    assert_eq!(
        doc.reference_output_as(find(&doc, "ref"), &Canonicalization::default(), &budget),
        Err(Unevaluable::WorkLimit)
    );
}

#[test]
fn a_document_outside_takes_its_size() {
    let doc = parse(&document(""));
    let content = vec![b'x'; TARGET];
    let output = |octets| {
        let budget = Budget::octets(octets);
        doc.external_output_as(
            find(&doc, "ref"),
            &content,
            &Canonicalization::default(),
            &budget,
        )
        .map(|output| output.octets)
    };
    assert_eq!(output(TARGET - 1), Err(Unevaluable::WorkLimit));
    assert_eq!(output(2 * TARGET), Ok(content.clone()));
}

#[test]
fn a_document_of_no_size_may_still_take_some_work() {
    assert_eq!(Budget::of(0).spend(1_000), Ok(()));
}

/// The cost of canonicalizing a small element with this `PrefixList`, against `octets`.
fn with_prefixes(prefixes: &str, octets: usize) -> Result<(), Unevaluable> {
    let doc = parse("<r><a Id=\"a\"/></r>");
    let c14n = Canonicalization {
        inclusive_prefixes: prefixes.split(' ').map(str::to_owned).collect(),
        ..Canonicalization::default()
    };
    let set = NodeSet::subtree(find(&doc, "a"));
    doc.canonicalize_within(&set, &c14n, &Budget::octets(octets))
        .map(drop)
}

#[test]
fn each_inclusive_prefix_takes_its_length_and_something_more() {
    let long = "p".repeat(TARGET);
    assert_eq!(with_prefixes(&long, TARGET), Err(Unevaluable::WorkLimit));
    assert_eq!(with_prefixes(&long, 2 * TARGET), Ok(()));
    let many = vec!["p"; TARGET].join(" ");
    assert_eq!(
        with_prefixes(&many, 2 * TARGET),
        Err(Unevaluable::WorkLimit)
    );
}
