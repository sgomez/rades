//! Golden vectors of commitment types for some signed data objects; `oracles/dss` validates them.

use crate::common;

use rades::xades::{self, Detached, Document, EnvelopedForm, Object, Options, PendingSignature};
use rades::{
    CommitmentType, CommitmentTypeIndication, DigestAlgorithm, SignatureAlgorithm, SigningTime,
};

const SIGNING_TIME: u64 = 1_792_584_000;
const RSA_SHA256: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);

fn commitments() -> Options {
    let indication = CommitmentTypeIndication::new;
    Options::default()
        .commitment_type_for_objects(indication(CommitmentType::ProofOfOrigin), [1])
        .commitment_type_for_objects(indication(CommitmentType::ProofOfReceipt), [1, 0])
        .commitment_type(indication(CommitmentType::ProofOfSender))
}

fn finish(name: &str, pending: PendingSignature) -> Vec<u8> {
    let value = common::sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
    let signature = pending.complete(&[value]).unwrap();
    common::assert_golden(&format!("xades/{name}.xml"), &signature);
    signature
}

fn time() -> SigningTime {
    SigningTime::from_unix_seconds(SIGNING_TIME).unwrap()
}

fn enveloping() -> Vec<u8> {
    let (text, bytes) = (
        common::read("xades/hello.txt"),
        common::read("xades/data.bin"),
    );
    let pending = xades::sign_enveloping_all(
        &[
            Object::new("text/plain", &text),
            Object::new("application/octet-stream", &bytes),
        ],
        &common::certificate("signer-rsa"),
        RSA_SHA256,
        time(),
        &commitments(),
    )
    .unwrap();
    finish("enveloping-commitment-objects", pending)
}

#[test]
fn an_enveloping_signature_with_commitments_for_some_objects_matches_its_golden_vector() {
    enveloping();
}

#[test]
fn a_tampered_commitment_for_objects_matches_its_golden_vector() {
    let text = String::from_utf8(enveloping()).unwrap();
    // ProofOfOrigin covered the second object; now it covers the first.
    let (from, to) = ("-2</xades:ObjectReference>", "-1</xades:ObjectReference>");
    let tampered = text.replacen(from, to, 1);
    assert_ne!(tampered, text);
    common::assert_golden(
        "xades/enveloping-commitment-objects-tampered.xml",
        tampered.as_bytes(),
    );
}

#[test]
fn an_enveloped_signature_with_a_commitment_for_its_object_matches_its_golden_vector() {
    let options = Options::default().commitment_type_for_objects(
        CommitmentTypeIndication::new(CommitmentType::ProofOfApproval),
        [0],
    );
    let pending = Document::open(&common::read("xades/document.xml"))
        .unwrap()
        .sign_enveloped(
            EnvelopedForm::Alone,
            "text/xml",
            &common::certificate("signer-rsa"),
            RSA_SHA256,
            time(),
            &options,
        )
        .unwrap();
    finish("enveloped-alone-commitment-object", pending);
}

#[test]
fn a_detached_signature_with_a_commitment_for_one_reference_matches_its_golden_vector() {
    let (text, bytes) = (
        common::read("xades/hello.txt"),
        common::read("xades/data.bin"),
    );
    let pending = xades::sign_detached(
        &[
            Detached::from_bytes("hello.txt", "text/plain", &text),
            Detached::from_bytes("data.bin", "application/octet-stream", &bytes),
        ],
        &common::certificate("signer-rsa"),
        RSA_SHA256,
        time(),
        &commitments(),
    )
    .unwrap();
    finish("detached-commitment-objects", pending);
}
