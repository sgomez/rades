//! What a `caIssuers` URL returns, added to the validation material.

use crate::common;

use common::cms::{content_info, tlv};
use proptest::prelude::*;
use rades::validation::ValidationMaterial;
use rades::{Certificate, Error};

const ID_DATA: &[u8] = b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x01";

fn pair() -> Vec<u8> {
    ["intermediate", "root"].map(common::certificate_der).concat()
}

/// The fields of a certs-only `SignedData` with `certificates`.
fn fields(certificates: &[u8]) -> Vec<Vec<u8>> {
    vec![
        tlv(0x02, &[1]),
        tlv(0x31, b""),
        tlv(0x30, ID_DATA),
        tlv(0xa0, certificates),
        tlv(0xa1, b""),
        tlv(0x31, b""),
    ]
}

fn certs_only() -> Vec<u8> {
    content_info(&fields(&pair()))
}

fn added(download: &[u8]) -> Result<Vec<Certificate>, Error> {
    let mut material = ValidationMaterial::new();
    let result = material.add_ca_issuers(download);
    if result.is_err() {
        assert_eq!(material, ValidationMaterial::new());
    }
    result.map(|()| material.certificates().to_vec())
}

fn assert_rejected(download: &[u8]) {
    assert!(matches!(added(download), Err(Error::InvalidCertificate(_))));
}

#[test]
fn a_der_certificate_is_added() {
    let added = added(&common::certificate_der("intermediate"));
    assert_eq!(added, Ok(vec![common::certificate("intermediate")]));
}

#[test]
fn a_certs_only_cms_in_der_or_ber_adds_its_certificates_in_order() {
    let expected = Ok(["intermediate", "root"].map(common::certificate).to_vec());
    assert_eq!(added(&certs_only()), expected);
    let ber = common::indefinite(&certs_only(), &common::certificates());
    assert_ne!(ber, certs_only());
    assert_eq!(added(&ber), expected);
}

#[test]
fn input_that_is_neither_is_rejected() {
    let pem = common::read("pki/root.crt");
    let signature = common::read("cades/bb-attached-rsa-sha256.p7m");
    let signed_data = |fields: Vec<Vec<u8>>| content_info(&fields);
    let empty = signed_data(fields(b""));
    let not_a_certificate = signed_data(fields(&tlv(0x30, &tlv(0x02, &[1]))));
    let mut with_content = fields(&pair());
    with_content[2] = tlv(0x30, &[ID_DATA, &tlv(0xa0, &tlv(0x04, b"hello"))].concat());
    let data = tlv(0x30, &[ID_DATA, &tlv(0xa0, &tlv(0x04, b"hello"))].concat());
    let trailing = [&certs_only()[..], &[0]].concat();
    let two = pair();
    for download in [
        &b""[..],
        b"<html>Not found</html>",
        &pem,
        &signature,
        &empty,
        &not_a_certificate,
        &signed_data(with_content),
        &data,
        &trailing,
        &two,
        &common::read("crl/v2.crl"),
    ] {
        assert_rejected(download);
    }
}

#[test]
fn truncated_input_is_rejected() {
    let ber = common::indefinite(&certs_only(), &common::certificates());
    for download in [common::certificate_der("root"), certs_only(), ber] {
        for length in 0..download.len() {
            assert_rejected(&download[..length]);
        }
    }
}

proptest! {
    #[test]
    fn changed_input_never_panics(at in any::<prop::sample::Index>(), byte in any::<u8>()) {
        let mut download = common::indefinite(&certs_only(), &common::certificates());
        let at = at.index(download.len());
        download[at] = byte;
        let _ = added(&download);
    }
}
