//! Tests of the XML engine.

mod c14n;
mod insert;
mod libxml2;
mod reader;
mod spec;
mod transform;

use super::{Canonicalization, Document, Method, NodeSet};

fn parse(xml: &str) -> Document {
    Document::parse(xml.as_bytes()).unwrap_or_else(|e| panic!("{e}: {xml}"))
}

fn c14n(method: Method, comments: bool) -> Canonicalization {
    Canonicalization::new(method, comments)
}

fn whole(xml: &str, method: Method, comments: bool) -> String {
    let doc = parse(xml);
    String::from_utf8(doc.canonicalize(&NodeSet::document(), &c14n(method, comments))).unwrap()
}

fn subtree(xml: &str, id: &str, c14n: &Canonicalization) -> String {
    let doc = parse(xml);
    let node = doc.find_id(id).unwrap();
    String::from_utf8(doc.canonicalize(&NodeSet::subtree(node), c14n)).unwrap()
}
