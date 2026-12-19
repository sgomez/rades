//! The ASiC-S with CAdES cases of `tests/asic/cases.tsv`, signed by rades; `oracles/dss`
//! validates and compares them.

use crate::common;

use common::zip::{Item, Zip};
use der::asn1::ObjectIdentifier;
use rades::asic::{Container, DataObject};
use rades::cades::{Certificates, Options};
use rades::time_stamp::TimeStampToken;
use rades::{
    CommitmentType, CommitmentTypeIndication, DataToSign, DigestAlgorithm, ExplicitPolicy,
    PolicyHashAlgorithm, SignatureAlgorithm, SignatureValue, SignerAttributesV2, SigningTime,
};

/// 2026-10-21T12:00:00Z, within the test signers' validity.
const SIGNING_TIME: u64 = 1_792_584_000;
const POLICY_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.3.4.5.6");

/// The data object of every case: the content `tests/tsa/content.tsr` time-stamps.
fn data_object() -> DataObject {
    DataObject::new(
        "content.txt",
        "text/plain",
        common::read("cades/content.txt"),
    )
}

/// The intermediate is embedded, as DSS does with the chain it is given.
fn options() -> Options {
    Options::default().certificates(Certificates::Chain(vec![common::certificate(
        "intermediate",
    )]))
}

fn value(signer: &str, algorithm: SignatureAlgorithm, data: &DataToSign) -> SignatureValue {
    match algorithm {
        SignatureAlgorithm::RsaPkcs1v15(_) => common::sign_rsa_pkcs1(signer, data),
        SignatureAlgorithm::RsaPss(_) => common::sign_rsa_pss(signer, data),
        _ => common::sign_ecdsa(signer, data),
    }
}

fn container(signer: &str, algorithm: SignatureAlgorithm, options: &Options) -> Vec<u8> {
    let pending = Container::new_s(data_object())
        .unwrap()
        .sign_cades(
            &common::certificate(signer),
            algorithm,
            SigningTime::from_unix_seconds(SIGNING_TIME).unwrap(),
            options,
        )
        .unwrap();
    let value = value(signer, algorithm, &pending.data_to_sign()[0]);
    pending.complete(&[value]).unwrap().0
}

fn check(name: &str, signer: &str, algorithm: SignatureAlgorithm, options: &Options) -> Vec<u8> {
    let bytes = container(signer, algorithm, options);
    assert_eq!(Container::open(&bytes).unwrap().deviations(), []);
    common::assert_golden(&format!("asic/{name}.asics"), &bytes);
    bytes
}

#[test]
fn every_algorithm_matches_its_golden_vector() {
    use DigestAlgorithm::{Sha256, Sha384, Sha512};
    use SignatureAlgorithm::{Ecdsa, RsaPkcs1v15, RsaPss};
    for (name, signer, algorithm) in [
        ("s-cades-rsa-sha256", "signer-rsa", RsaPkcs1v15(Sha256)),
        ("s-cades-rsa-sha384", "signer-rsa", RsaPkcs1v15(Sha384)),
        ("s-cades-rsa-sha512", "signer-rsa", RsaPkcs1v15(Sha512)),
        ("s-cades-rsa-pss-sha256", "signer-rsa", RsaPss(Sha256)),
        ("s-cades-rsa-pss-sha512", "signer-rsa", RsaPss(Sha512)),
        ("s-cades-ecdsa-sha256", "signer-ecdsa", Ecdsa(Sha256)),
        (
            "s-cades-ecdsa-p384-sha384",
            "signer-ecdsa-p384",
            Ecdsa(Sha384),
        ),
        (
            "s-cades-ecdsa-p521-sha512",
            "signer-ecdsa-p521",
            Ecdsa(Sha512),
        ),
    ] {
        check(name, signer, algorithm, &options());
    }
}

#[test]
fn every_property_matches_its_golden_vector() {
    let token: TimeStampToken = common::time_stamp_request("content")
        .check(&common::read("tsa/content.tsr"))
        .unwrap();
    let policy = ExplicitPolicy::new(
        POLICY_OID,
        PolicyHashAlgorithm::Digest(DigestAlgorithm::Sha256),
        vec![0x5a; 32],
    );
    for (name, options) in [
        (
            "s-cades-content-time-stamp",
            options().content_time_stamp(token),
        ),
        (
            "s-cades-commitment",
            options().commitment_type(CommitmentTypeIndication::new(CommitmentType::ProofOfOrigin)),
        ),
        (
            "s-cades-role",
            options().signer_attributes(SignerAttributesV2::claimed_roles(["supplier"])),
        ),
        ("s-cades-policy", options().signature_policy(policy)),
    ] {
        check(
            name,
            "signer-rsa",
            SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256),
            &options,
        );
    }
}

/// The container of `s-cades-rsa-sha256` rebuilt with one part changed, which DSS must fail.
#[test]
fn tampered_copies_match_their_golden_vectors() {
    let bytes = container(
        "signer-rsa",
        SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256),
        &options(),
    );
    let container = Container::open(&bytes).unwrap();
    let content = container.data_objects()[0].content().to_vec();
    let signature = container.signature_files()[0].bytes().to_vec();
    let rebuild = |mimetype: &[u8], content: &[u8], signature: &[u8]| {
        Zip::new(vec![
            Item::stored("mimetype", mimetype),
            Item::deflated("content.txt", content),
            Item::deflated("META-INF/signature.p7s", signature),
        ])
        .bytes()
    };
    let mimetype = b"application/vnd.etsi.asic-s+zip";
    let mut other_content = content.clone();
    other_content[0] ^= 1;
    let mut other_signature = signature.clone();
    let last = other_signature.len() - 1;
    other_signature[last] ^= 1;
    for (name, tampered) in [
        (
            "s-cades-tampered-mimetype",
            rebuild(b"application/vnd.etsi.asic-e+zip", &content, &signature),
        ),
        (
            "s-cades-tampered-data-object",
            rebuild(mimetype, &other_content, &signature),
        ),
        (
            "s-cades-tampered-signature",
            rebuild(mimetype, &content, &other_signature),
        ),
    ] {
        common::assert_golden(&format!("asic/{name}.asics"), &tampered);
    }
}
