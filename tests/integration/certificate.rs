use std::time::Duration;

use rades::{Certificate, ObjectIdentifier};

use crate::common::{certificate, certificate_der, replace};

#[test]
fn the_subject_and_issuer_are_rfc_4514_strings() {
    let signer = certificate("signer-rsa");

    assert_eq!(signer.subject(), "CN=rades test signer RSA,O=rades test");
    assert_eq!(signer.issuer(), "CN=rades test intermediate CA,O=rades test");
}

#[test]
fn a_dn_with_a_multi_valued_rdn_is_escaped() {
    let dn = certificate("dn");

    assert_eq!(
        dn.subject(),
        "CN=rades test DN,\
         2.5.4.97=#0c0e56415445532d3030303030303030,\
         OU=\\#unit+SERIALNUMBER=TINES-00000000T,\
         O=\\ #rades\\, \\\"test\\\"\\; \\<ñ\\> \\\\ \\+\\ ,\
         C=ES"
    );
    assert_eq!(dn.issuer(), dn.subject());
}

#[test]
fn the_serial_number_and_validity_are_the_certificates() {
    let signer = certificate("signer-rsa");

    assert_eq!(
        signer.serial_number(),
        b"\x77\x99\x22\x86\x3f\x04\xf8\xe9\x9e\x44\x1c\xd1\xea\x6f\x2a\x54\x9d\x7c\x7c\x43"
    );
    assert_eq!(signer.not_before(), Duration::from_secs(1_792_582_838));
    assert_eq!(signer.not_after(), Duration::from_secs(4_946_182_838));
}

#[test]
fn the_subject_attributes_are_in_dn_order_as_oids_and_strings() {
    let attribute = |oid, value: &str| (ObjectIdentifier::new_unwrap(oid), value.to_owned());

    assert_eq!(
        certificate("dn").subject_attributes(),
        [
            attribute("2.5.4.6", "ES"),
            attribute("2.5.4.10", " #rades, \"test\"; <ñ> \\ + "),
            attribute("2.5.4.11", "#unit"),
            attribute("2.5.4.5", "TINES-00000000T"),
            attribute("2.5.4.97", "VATES-00000000"),
            attribute("2.5.4.3", "rades test DN"),
        ]
    );
}

/// `dn.crt` with the tag of the value `ES` replaced, in the issuer and the subject.
fn country_tagged(tag: u8) -> String {
    let mut der = certificate_der("dn");
    let starts: Vec<usize> = (0..der.len() - 3)
        .filter(|&i| der[i..i + 4] == [0x13, 2, b'E', b'S'])
        .collect();
    for start in starts {
        der[start] = tag;
    }
    let certificate = Certificate::from_der(&der).unwrap();
    certificate.subject_attributes()[0].1.clone()
}

#[test]
fn an_attribute_is_read_from_the_other_string_types_or_given_in_hex() {
    assert_eq!(country_tagged(0x1e), "\u{4553}", "BMPString");
    assert_eq!(country_tagged(0x14), "ES", "TeletexString");
    assert_eq!(country_tagged(0x04), "#04024553", "OCTET STRING");
}

#[test]
fn a_bmp_string_of_an_odd_number_of_octets_is_given_in_hex() {
    let der = replace(&certificate_der("dn"), b"\x0c\x05#unit", b"\x1e\x05#unit");
    let certificate = Certificate::from_der(&der).unwrap();
    assert_eq!(certificate.subject_attributes()[2].1, "#1e0523756e6974");
}
