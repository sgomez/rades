//! One key function drives phase 2 of every format through [`Pending`].

use crate::common;

use rades::asic::{Container, DataObject, Target};
use rades::cades::{self, Content};
use rades::jades::{self, Payload, Serialization};
use rades::pades::Document;
use rades::{DigestAlgorithm, Pending, SignatureAlgorithm, SigningTime, xades};

const SIGNER: &str = "signer-ecdsa";
const ES256: SignatureAlgorithm = SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256);

fn time() -> SigningTime {
    SigningTime::from_unix_seconds(common::pades::SIGNING_TIME).unwrap()
}

/// The caller's side of phase 2, written once for any format.
fn sign_with_key<P: Pending>(pending: P) -> P::Output {
    let values: Vec<_> = pending
        .data_to_sign()
        .iter()
        .map(|data| common::sign_ecdsa(SIGNER, data))
        .collect();
    pending.complete(&values).unwrap()
}

#[test]
fn the_same_key_function_completes_every_format() {
    let certificate = common::certificate(SIGNER);
    let cms = sign_with_key(
        cades::sign(
            Content::Attached(b"hello"),
            &certificate,
            ES256,
            time(),
            &cades::Options::default(),
        )
        .unwrap(),
    );
    assert_eq!(cades::decode(&cms).unwrap().signers().len(), 1);

    let pdf = common::pdf::one_page("", &[]).build();
    let pending = Document::open(&pdf)
        .unwrap()
        .sign(
            &certificate,
            ES256,
            time(),
            &rades::pades::Options::default(),
            &mut common::FixedRng(0x91),
        )
        .unwrap();
    let signed = sign_with_key(pending);
    let document = Document::open(&signed).unwrap();
    assert!(document.signature_fields()[0].signature().is_some());

    let xml = sign_with_key(
        xades::sign_enveloping(
            b"hello",
            "text/plain",
            &certificate,
            ES256,
            time(),
            &xades::Options::default(),
        )
        .unwrap(),
    );
    assert_eq!(xades::Document::open(&xml).unwrap().signatures().len(), 1);

    let container = Container::new_s(DataObject::new(
        "hello.txt",
        "text/plain",
        b"hello".to_vec(),
    ))
    .unwrap()
    .sign_cades(&certificate, ES256, time(), &cades::Options::default())
    .unwrap();
    let (zip, target) = sign_with_key(container);
    assert!(matches!(target, Target::Cades(_)));
    assert!(Container::open(&zip).is_ok());

    let jws = sign_with_key(
        jades::sign(
            Payload::Attached(b"hello"),
            Serialization::Compact,
            &certificate,
            ES256,
            time(),
            &jades::Options::default(),
        )
        .unwrap(),
    );
    assert_eq!(String::from_utf8(jws).unwrap().split('.').count(), 3);
}
