//! What the reader puts in the tree.

use super::{find, parse};

#[test]
fn an_empty_default_namespace_leaves_an_element_in_none() {
    let doc = parse("<r xmlns=\"urn:d\"><e xmlns=\"\" Id=\"e\"/></r>");
    assert_eq!(doc.element(find(&doc, "e")).unwrap().namespace, None);
}
