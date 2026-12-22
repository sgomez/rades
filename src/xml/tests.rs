//! Tests of the XML engine.

mod budget;
mod c14n;
mod corpus;
mod encodings;
mod insert;
mod spec;
mod transform;
mod tree;
mod vectors;

use super::Document;
use super::c14n::{Canonicalization, Method, NodeSet};
use super::tree::{Kind, NodeId};

const METHODS: [Method; 3] = [Method::Inclusive10, Method::Inclusive11, Method::Exclusive];

fn parse(xml: &str) -> Document {
    Document::parse(xml.as_bytes()).unwrap_or_else(|e| panic!("{e}: {xml}"))
}

fn find(doc: &Document, id: &str) -> NodeId {
    let found: Vec<NodeId> = (0..doc.nodes.len())
        .map(NodeId)
        .filter(
            |&n| matches!(&doc.node(n).kind, Kind::Element(e) if e.identifiers().any(|v| v == id)),
        )
        .collect();
    assert_eq!(found.len(), 1, "one element with identifier {id}");
    found[0]
}

fn output(doc: &Document, set: &NodeSet, c14n: &Canonicalization) -> String {
    String::from_utf8(doc.canonicalize(set, c14n)).expect("canonical XML is UTF-8")
}

fn whole(xml: &str, method: Method, comments: bool) -> String {
    output(
        &parse(xml),
        &NodeSet::document(),
        &Canonicalization::new(method, comments),
    )
}

fn subtree(xml: &str, id: &str, c14n: &Canonicalization) -> String {
    let doc = parse(xml);
    output(&doc, &NodeSet::subtree(find(&doc, id)), c14n)
}
