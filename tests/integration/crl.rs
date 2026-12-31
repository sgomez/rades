//! Building CRLs from the bytes the caller downloaded.

use std::time::Duration;

use rades::validation::ValidationMaterial;
use rades::{Crl, Error, RevocationReason};
use sha2::{Digest as _, Sha256};

use crate::common;

/// 2026-01-01 and 2026-02-01, as `tests/crl/generate.sh` sets them.
const THIS_UPDATE: Duration = Duration::from_secs(1_767_225_600);
const NEXT_UPDATE: Duration = Duration::from_secs(1_769_904_000);
/// 2025-12-01, 2025-12-02 and 2025-12-03.
const DEC_1: Duration = Duration::from_secs(1_764_547_200);
const DEC_2: Duration = Duration::from_secs(1_764_633_600);
const DEC_3: Duration = Duration::from_secs(1_764_720_000);

fn crl(name: &str) -> Crl {
    Crl::from_der(&common::read(&format!("crl/{name}.crl"))).unwrap()
}

fn entry(crl: &Crl, serial: &[u8]) -> Option<(Duration, Option<RevocationReason>)> {
    crl.entry(serial)
        .map(|entry| (entry.revocation_date(), entry.reason()))
}

#[test]
fn a_crl_states_its_issuer_and_dates_and_keeps_its_bytes() {
    let der = common::read("crl/v2.crl");
    let crl = Crl::from_der(&der).unwrap();

    assert_eq!(crl.issuer(), "CN=rades test intermediate CA,O=rades test");
    assert_eq!(crl.this_update(), THIS_UPDATE);
    assert_eq!(crl.next_update(), Some(NEXT_UPDATE));
    assert_eq!(crl.as_bytes(), der);
    assert_eq!(crl.sha256()[..], Sha256::digest(&der)[..]);
}

#[test]
fn a_serial_number_is_looked_up_with_its_date_and_reason() {
    let crl = crl("v2");

    assert_eq!(
        entry(&crl, &[0x10, 0x01]),
        Some((DEC_1, Some(RevocationReason::KeyCompromise)))
    );
    // As `Certificate::serial_number` gives one with the high bit set.
    assert_eq!(
        entry(&crl, &[0x00, 0x80, 0xff]),
        Some((DEC_2, Some(RevocationReason::CertificateHold)))
    );
    assert_eq!(entry(&crl, &[0x10, 0x03]), Some((DEC_3, None)));
    assert_eq!(entry(&crl, &[0x10, 0x02]), None);
    assert_eq!(entry(&crl, &[0x80, 0xff]), None);
    assert_eq!(entry(&crl, &[]), None);
}

#[test]
fn a_v1_crl_is_read() {
    let crl = crl("v1");

    assert_eq!(crl.issuer(), "CN=rades test intermediate CA,O=rades test");
    assert_eq!(entry(&crl, &[0x20, 0x01]), Some((DEC_1, None)));
}

#[test]
fn delta_indirect_and_partial_reason_crls_are_told_apart() {
    let kinds = |name| {
        let crl = crl(name);
        [
            crl.is_delta(),
            crl.is_indirect(),
            crl.is_limited_to_some_reasons(),
        ]
    };

    assert_eq!(kinds("v1"), [false, false, false]);
    assert_eq!(kinds("v2"), [false, false, false]);
    assert_eq!(kinds("user-certificates"), [false, false, false]);
    assert_eq!(kinds("delta"), [true, false, false]);
    assert_eq!(kinds("indirect"), [false, true, false]);
    assert_eq!(kinds("some-reasons"), [false, false, true]);
}

fn rejected(der: &[u8]) -> bool {
    matches!(Crl::from_der(der), Err(Error::InvalidCrl(_)))
}

#[test]
fn foreign_input_is_an_error() {
    assert!(rejected(b""));
    assert!(rejected(b"<html>not found</html>"));
    assert!(rejected(b"\x30\x00"));
    assert!(rejected(&common::certificate_der("signer-rsa")));
    assert!(rejected(&common::read("tsa/content.tsr")));
    assert!(rejected(&common::read("pki/cades-bb.p7m")));
    let pem = common::read("pki/signer-rsa.crt");
    assert!(rejected(&pem));
}

#[test]
fn truncated_or_followed_input_is_an_error() {
    let der = common::read("crl/v2.crl");

    for length in 0..der.len() {
        assert!(rejected(&der[..length]), "{length} bytes");
    }
    assert!(rejected(&[&der[..], &[0]].concat()));
}

#[test]
fn no_altered_byte_makes_it_panic() {
    for name in ["v1", "v2", "indirect", "some-reasons"] {
        let der = common::read(&format!("crl/{name}.crl"));
        for at in 0..der.len() {
            for byte in [0x00, 0x01, 0x30, 0x80, 0x84, 0xff] {
                let mut altered = der.clone();
                altered[at] = byte;
                if let Ok(crl) = Crl::from_der(&altered) {
                    let _ = (crl.issuer(), crl.entry(&[0x10, 0x01]));
                }
            }
        }
    }
}

#[test]
fn validation_material_keeps_the_crls_it_is_given() {
    let mut material = ValidationMaterial::new();
    material.add_crl(crl("v1"));
    material.add_crl(crl("v2"));

    assert_eq!(material.crls(), [crl("v1"), crl("v2")]);
}
