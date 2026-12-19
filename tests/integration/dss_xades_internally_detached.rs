//! Internally detached XAdES golden vectors; `oracles/dss` validates every signature in them,
//! `oracles/autofirma` verifies them, and `CompareXades.java` signs the first two the same way.

use crate::common;

use rades::xades::{Document, Options};
use rades::{DigestAlgorithm, SignatureAlgorithm, SigningTime};

/// 2026-10-21T12:00:00Z, within the test signers' validity.
const SIGNING_TIME: u64 = 1_792_584_000;
const RSA_SHA256: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);
const ECDSA_SHA256: SignatureAlgorithm = SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256);

fn sign(name: &str, input: &str, target: &str, options: &Options) -> Vec<u8> {
    let pending = Document::open(&common::read(input))
        .unwrap()
        .sign_internally_detached(
            target,
            "text/xml",
            &common::certificate("signer-rsa"),
            RSA_SHA256,
            SigningTime::from_unix_seconds(SIGNING_TIME).unwrap(),
            options,
        )
        .unwrap();
    let value = common::sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
    let signed = pending.complete(&[value]).unwrap();
    common::assert_golden(&format!("xades/{name}.xml"), &signed);
    signed
}

fn co_sign(name: &str, input: &[u8], target: &str, mime_type: &str) -> Vec<u8> {
    let pending = Document::open(input)
        .unwrap()
        .co_sign_internally_detached(
            target,
            mime_type,
            &common::certificate("signer-ecdsa"),
            ECDSA_SHA256,
            SigningTime::from_unix_seconds(SIGNING_TIME + 3600).unwrap(),
            &Options::default(),
        )
        .unwrap();
    let value = common::sign_ecdsa("signer-ecdsa", &pending.data_to_sign()[0]);
    let both = pending.complete(&[value]).unwrap();
    common::assert_golden(&format!("xades/{name}.xml"), &both);
    both
}

#[test]
fn internally_detached_signatures_match_their_golden_vectors() {
    let root = sign(
        "internally-detached",
        "xades/internal.xml",
        "header",
        &Options::default(),
    );
    let tampered = common::replace(&root, b"Hello", b"Jello");
    common::assert_golden("xades/internally-detached-tampered.xml", &tampered);
    let inside = sign(
        "internally-detached-insertion",
        "xades/internal.xml",
        "header",
        &Options::default().insertion_point("section"),
    );
    let tampered = common::replace(&inside, b"Hello", b"Jello");
    common::assert_golden(
        "xades/internally-detached-insertion-tampered.xml",
        &tampered,
    );
}

#[test]
fn co_signatures_of_internally_detached_signatures_match_their_golden_vectors() {
    let first = sign(
        "internally-detached",
        "xades/internal.xml",
        "header",
        &Options::default(),
    );
    let both = co_sign("internally-detached-cosign", &first, "header", "text/xml");
    let second = common::replace(&both, b"T13:00:00Z<", b"T14:00:00Z<");
    common::assert_golden(
        "xades/internally-detached-cosign-tampered-second.xml",
        &second,
    );
    let autofirma = co_sign(
        "autofirma-detached-rsa-cosign",
        &common::read("autofirma/xades-detached-rsa.xml"),
        &autofirma_content_id(),
        "text/plain",
    );
    let second = common::replace(&autofirma, b"T13:00:00Z<", b"T14:00:00Z<");
    common::assert_golden(
        "xades/autofirma-detached-rsa-cosign-tampered-second.xml",
        &second,
    );
}

fn autofirma_content_id() -> String {
    let xml = String::from_utf8(common::read("autofirma/xades-detached-rsa.xml")).unwrap();
    let content = &xml[xml.find("<CONTENT").unwrap()..];
    let id = &content[content.find(" Id=\"").unwrap() + 5..];
    id[..id.find('"').unwrap()].to_owned()
}
