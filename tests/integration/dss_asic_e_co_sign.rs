//! The ASiC-E O-06 cases of `tests/asic/cases.tsv`: data objects added to containers of rades
//! and DSS, and a new signature over them; `oracles/dss` validates and compares them.

use crate::common;

use common::zip::{Item, Zip, records};
use rades::asic::{Container, DataObject};
use rades::{DigestAlgorithm, SignatureAlgorithm, SigningTime, xades};

/// 2026-10-21T12:00:00Z, within the test signers' validity.
const SIGNING_TIME: u64 = 1_792_584_000;

/// `container` with `added` joined to it, and a new signature over `signed` by the ECDSA signer.
fn co_sign(container: &[u8], added: Vec<DataObject>, signed: &[&str]) -> Vec<u8> {
    let mut container = Container::open(container).unwrap();
    if !added.is_empty() {
        container = container.add_data_objects(added).unwrap();
    }
    let pending = container
        .sign_xades(
            signed,
            &common::certificate("signer-ecdsa"),
            SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256),
            SigningTime::from_unix_seconds(SIGNING_TIME).unwrap(),
            &xades::Options::default(),
        )
        .unwrap();
    let value = common::sign_ecdsa("signer-ecdsa", &pending.data_to_sign()[0]);
    pending.complete(&[value]).unwrap().0
}

fn check(case: &str, bytes: &[u8], signature_files: usize) {
    let container = Container::open(bytes).unwrap();
    assert_eq!(container.deviations(), []);
    assert_eq!(container.signature_files().len(), signature_files);
    common::assert_golden(&format!("asic/{case}.asice"), bytes);
}

fn hello(name: &str) -> DataObject {
    DataObject::new(name, "text/plain", common::read("dss/hello.txt"))
}

#[test]
fn rades_containers_get_a_second_signature() {
    let bytes = co_sign(
        &common::read("asic/e-xades-two.asice"),
        Vec::new(),
        &["ñandú 100%.txt", "docs/sub folder/hello.txt"],
    );
    check("e-xades-cosign", &bytes, 2);
}

#[test]
fn rades_containers_take_data_objects_and_a_signature_over_them() {
    let bytes = co_sign(
        &common::read("asic/e-xades-one.asice"),
        vec![hello("hello.txt")],
        &["content.txt", "hello.txt"],
    );
    check("e-xades-add-data", &bytes, 2);
}

#[test]
fn dss_containers_get_a_second_signature() {
    let bytes = co_sign(
        &common::read("asic/foreign/dss-e-xades-two.asice"),
        Vec::new(),
        &["café notes.txt", "docs/data.bin"],
    );
    check("foreign-e-xades-cosign", &bytes, 2);
}

#[test]
fn dss_containers_take_data_objects_and_a_signature_over_them() {
    let bytes = co_sign(
        &common::read("asic/foreign/dss-e-xades-one.asice"),
        vec![hello("added.txt")],
        &["hello.txt", "added.txt"],
    );
    check("foreign-e-xades-add-data", &bytes, 2);
}

fn inflated(local: &[u8]) -> Vec<u8> {
    let le16 = |at: usize| usize::from(u16::from_le_bytes([local[at], local[at + 1]]));
    let size = u32::from_le_bytes(local[18..22].try_into().unwrap()) as usize;
    let at = 30 + le16(26) + le16(28);
    match le16(8) {
        0 => local[at..at + size].to_vec(),
        _ => miniz_oxide::inflate::decompress_to_vec(&local[at..at + size]).unwrap(),
    }
}

/// `e-xades-add-data` with the added data object changed, which DSS must fail.
#[test]
fn a_tampered_added_data_object_matches_its_golden_vector() {
    let items: Vec<Item> = records(&common::read("asic/e-xades-add-data.asice"))
        .iter()
        .map(|r| {
            let name = String::from_utf8(r.name.clone()).unwrap();
            let mut content = inflated(&r.local);
            if name == "hello.txt" {
                content[0] ^= 1;
            }
            if name == "mimetype" {
                Item::stored(&name, &content)
            } else {
                Item::deflated(&name, &content)
            }
        })
        .collect();
    common::assert_golden(
        "asic/e-xades-add-data-tampered-data-object.asice",
        &Zip::new(items).bytes(),
    );
}
