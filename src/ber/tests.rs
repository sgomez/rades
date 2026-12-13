use super::Element;

#[test]
fn an_identifier_of_several_bytes_is_read_whole() {
    let ber = b"\xbf\x81\x01\x80\x02\x01\x05\x00\x00";
    let element = Element::from_ber(ber).unwrap();
    assert_eq!(element.contents(), b"\x02\x01\x05");
    assert_eq!(element.to_der().unwrap(), b"\xbf\x81\x01\x03\x02\x01\x05");
}
