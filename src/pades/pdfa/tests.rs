use super::declared;

#[test]
fn a_name_that_only_ends_like_the_attribute_is_not_it() {
    let xmp = "xmlns:p=\"http://www.aiim.org/pdfa/ns/id/\" xp:part=\"3\"";
    assert_eq!(declared(xmp), None);
}
