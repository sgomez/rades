//! What an inserted subtree inherits from where it goes.

use super::{find, parse};

#[test]
fn only_xml_base_lang_and_space_are_inherited() {
    let doc = parse("<r xml:id=\"r\" lang=\"es\" space=\"preserve\"><a Id=\"a\"/></r>");
    assert_eq!(doc.inherited_attribute(find(&doc, "a")), None);
    let doc = parse("<r xml:space=\"preserve\"><a Id=\"a\"/></r>");
    assert_eq!(
        doc.inherited_attribute(find(&doc, "a")).as_deref(),
        Some("xml:space")
    );
}
