use std::time::Duration;

use der::{Decode, Encode};

use super::Crl;
use crate::ber::tlv;

fn der(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/crl/{name}.crl", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(path).unwrap()
}

fn element(tag: u8, contents: &[&[u8]]) -> Vec<u8> {
    tlv(&[tag], &contents.concat()).unwrap()
}

/// An unsigned CRL: `version`, the entries and the extensions of the CRL, as given.
fn unsigned(version: &[u8], entries: &[u8], extensions: &[u8]) -> Vec<u8> {
    let algorithm = element(0x30, &[b"\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x03"]);
    let tbs = element(
        0x30,
        &[
            version,
            &algorithm,
            &element(0x30, &[]),
            b"\x17\x0d260101000000Z",
            entries,
            extensions,
        ],
    );
    element(0x30, &[&tbs, &algorithm, b"\x03\x02\x00\x00"])
}

const V2: &[u8] = b"\x02\x01\x01";

/// An entry of serial number `serial`, with `extensions` if any.
fn entry(serial: &[u8], extensions: &[u8]) -> Vec<u8> {
    element(
        0x30,
        &[
            &element(0x02, &[serial]),
            b"\x17\x0d251201000000Z",
            extensions,
        ],
    )
}

fn extension(oid: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
    let critical: &[u8] = if critical { b"\x01\x01\xff" } else { b"" };
    element(
        0x30,
        &[&element(0x06, &[oid]), critical, &element(0x04, &[value])],
    )
}

fn entries(entries: &[Vec<u8>]) -> Vec<u8> {
    element(0x30, &[&entries.concat()])
}

#[test]
fn the_signed_part_is_the_received_bytes() {
    // An empty `revokedCertificates` and a `GeneralizedTime` before 2050 do not survive
    // decoding and encoding again.
    let algorithm = element(0x30, &[b"\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x03"]);
    let tbs = element(
        0x30,
        &[
            &algorithm,
            &element(0x30, &[]),
            b"\x18\x0f20260101000000Z",
            b"\x30\x00",
        ],
    );
    let crl = Crl::from_der(&element(0x30, &[&tbs, &algorithm, b"\x03\x02\x00\x2a"])).unwrap();

    assert_eq!(crl.signed_part(), tbs);
    assert_eq!(crl.signature(), [0x2a]);
    assert_eq!(crl.signature_algorithm().to_der().unwrap(), algorithm);
    let reencoded =
        x509_cert::crl::CertificateList::<x509_cert::certificate::Rfc5280>::from_der(&der("v2"))
            .unwrap();
    assert_eq!(
        Crl::from_der(&der("v2")).unwrap().signature(),
        reencoded.signature.as_bytes().unwrap()
    );
}

#[test]
fn a_v1_crl_has_no_extensions() {
    let v1 = Crl::from_der(&der("v1")).unwrap();

    assert_eq!(v1.extensions(), []);
    let v2 = Crl::from_der(&der("v2")).unwrap();
    assert_eq!(v2.extensions().len(), 1);

    let some = element(0xa0, &[&entries(&[extension(b"\x2a\x03", false, b"")])]);
    assert!(Crl::from_der(&unsigned(V2, b"", &some)).is_ok());
    assert!(Crl::from_der(&unsigned(b"", b"", &some)).is_err());
    let reason = entries(&[extension(b"\x55\x1d\x15", false, b"\x0a\x01\x01")]);
    let revoked = entries(&[entry(b"\x01", &reason)]);
    assert!(Crl::from_der(&unsigned(V2, &revoked, b"")).is_ok());
    assert!(Crl::from_der(&unsigned(b"", &revoked, b"")).is_err());
}

#[test]
fn what_cannot_be_read_is_an_error_when_it_is_built() {
    let built = |version: &[u8], revoked: &[u8], extensions: &[u8]| {
        Crl::from_der(&unsigned(version, revoked, extensions)).is_ok()
    };
    let reason = |value: &[u8]| entries(&[extension(b"\x55\x1d\x15", false, value)]);
    let one = |entry: Vec<u8>| entries(&[entry]);

    assert!(built(V2, &one(entry(b"\x01", b"")), b""));
    assert!(!built(b"\x02\x01\x02", b"", b""), "version 3");
    assert!(!built(V2, &one(entry(b"\x00\x01", b"")), b""), "serial");
    assert!(
        !built(V2, &one(entry(b"\x01", &reason(b"\x0a\x01\x07"))), b""),
        "reason 7"
    );
    let twice = entry(
        b"\x01",
        &entries(&[
            extension(b"\x55\x1d\x15", false, b"\x0a\x01\x01"),
            extension(b"\x55\x1d\x15", false, b"\x0a\x01\x01"),
        ]),
    );
    assert!(!built(V2, &one(twice), b""), "repeated entry extension");
    for (oid, name) in [
        (b"\x55\x1d\x1c", "issuing distribution point"),
        (b"\x55\x1d\x1b", "delta indicator"),
    ] {
        let broken = element(0xa0, &[&entries(&[extension(oid, true, b"\x05\x00")])]);
        assert!(!built(V2, b"", &broken), "{name}");
    }
}

#[test]
fn the_signature_algorithm_must_be_the_signed_one() {
    let mut altered = der("v2");
    let at = altered.len() - altered.iter().rev().position(|b| *b == 0x03).unwrap();
    assert!(Crl::from_der(&altered).is_ok());
    // The last byte of the outer OID, just before the signature's `BIT STRING`.
    let outer = altered
        .windows(8)
        .rposition(|w| w == b"\x2a\x86\x48\xce\x3d\x04\x03\x03")
        .unwrap();
    altered[outer + 7] = 0x02;
    assert!(outer < at);
    assert!(Crl::from_der(&altered).is_err());
}

#[test]
fn entries_that_need_another_issuer_or_an_unknown_extension_are_noticed() {
    let with = |oid: &[u8], critical| {
        let extensions = entries(&[extension(oid, critical, b"\x30\x00")]);
        let revoked = entries(&[entry(b"\x01", &extensions)]);
        Crl::from_der(&unsigned(V2, &revoked, b"")).unwrap()
    };

    assert!(with(b"\x55\x1d\x1d", true).is_indirect());
    assert_eq!(
        with(b"\x55\x1d\x1d", true).unknown_critical_entry_extension(),
        None
    );
    assert_eq!(
        with(b"\x2a\x03", true).unknown_critical_entry_extension(),
        Some(der::asn1::ObjectIdentifier::new_unwrap("1.2.3"))
    );
    assert_eq!(
        with(b"\x2a\x03", false).unknown_critical_entry_extension(),
        None
    );
}

#[test]
fn a_large_crl_is_looked_up() {
    let serial = |n: u32| (0x0100_0000 + n).to_be_bytes();
    let revoked: Vec<_> = (0..100_000).map(|n| entry(&serial(n), b"")).collect();
    let crl = Crl::from_der(&unsigned(V2, &entries(&revoked), b"")).unwrap();

    let last = crl.entry(&serial(99_999)).unwrap();
    assert_eq!(last.revocation_date(), Duration::from_secs(1_764_547_200));
    assert!(crl.entry(&serial(100_000)).is_none());
}

#[test]
fn judging_has_the_issuer_and_the_scope() {
    let crl = Crl::from_der(&der("user-certificates")).unwrap();
    let pem = std::fs::read(format!(
        "{}/tests/pki/intermediate.crt",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    let pem = std::str::from_utf8(&pem).unwrap();
    let intermediate = crate::Certificate::from_pem(pem).unwrap();

    assert_eq!(
        crl.issuer_name(),
        intermediate.inner().tbs_certificate().subject()
    );
    let point = crl.issuing_distribution_point().unwrap();
    assert!(point.only_contains_user_certs);
    assert!(!point.only_contains_ca_certs);
}
