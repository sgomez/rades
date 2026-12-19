use super::{decimal, escape};

#[test]
fn text_and_attribute_values_escape_what_canonical_xml_escapes_in_each() {
    let raw = "&<>\"\t\n\r";
    assert_eq!(escape(raw, false), "&amp;&lt;&gt;\"\t\n&#xD;");
    assert_eq!(escape(raw, true), "&amp;&lt;>&quot;&#x9;&#xA;&#xD;");
}

#[test]
fn zero_and_a_padded_integer_are_written_without_leading_zeros() {
    assert_eq!(decimal(&[0]), "0");
    assert_eq!(decimal(&[0, 0x80]), "128");
}
