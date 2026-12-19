//! The ASiC-S with XAdES cases of `tests/asic/cases.tsv`, signed by rades; `oracles/dss`
//! validates and compares them.

use crate::common;

use common::zip::{Item, Zip};
use der::asn1::ObjectIdentifier;
use rades::asic::{Container, DataObject};
use rades::time_stamp::TimeStampToken;
use rades::xades::Options;
use rades::{
    CommitmentType, CommitmentTypeIndication, DataToSign, DigestAlgorithm, ExplicitPolicy,
    PolicyHashAlgorithm, SignatureAlgorithm, SignatureValue, SignerAttributesV2, SignerLocation,
    SigningTime,
};

/// 2026-10-21T12:00:00Z, within the test signers' validity.
const SIGNING_TIME: u64 = 1_792_584_000;
const POLICY_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.3.4.5.6");
const RSA_SHA256: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);

/// A data object with the content `tests/tsa/content.tsr` time-stamps.
fn data_object(name: &str) -> DataObject {
    DataObject::new(name, "text/plain", common::read("cades/content.txt"))
}

fn value(signer: &str, algorithm: SignatureAlgorithm, data: &DataToSign) -> SignatureValue {
    match algorithm {
        SignatureAlgorithm::RsaPkcs1v15(_) => common::sign_rsa_pkcs1(signer, data),
        SignatureAlgorithm::RsaPss(_) => common::sign_rsa_pss(signer, data),
        _ => common::sign_ecdsa(signer, data),
    }
}

fn container(
    name: &str,
    signer: &str,
    algorithm: SignatureAlgorithm,
    options: &Options,
    content_time_stamp: Option<&TimeStampToken>,
) -> Vec<u8> {
    let mut pending = Container::new_s(data_object(name))
        .unwrap()
        .sign_xades(
            &[name],
            &common::certificate(signer),
            algorithm,
            SigningTime::from_unix_seconds(SIGNING_TIME).unwrap(),
            options,
        )
        .unwrap();
    if let Some(token) = content_time_stamp {
        pending = pending.content_time_stamp(token).unwrap();
    }
    let value = value(signer, algorithm, &pending.data_to_sign()[0]);
    pending.complete(&[value]).unwrap().0
}

fn check(case: &str, bytes: &[u8]) {
    assert_eq!(Container::open(bytes).unwrap().deviations(), []);
    common::assert_golden(&format!("asic/{case}.asics"), bytes);
}

#[test]
fn every_algorithm_matches_its_golden_vector() {
    use DigestAlgorithm::{Sha256, Sha384, Sha512};
    use SignatureAlgorithm::{Ecdsa, RsaPkcs1v15, RsaPss};
    for (case, signer, algorithm) in [
        ("s-xades-rsa-sha256", "signer-rsa", RsaPkcs1v15(Sha256)),
        ("s-xades-rsa-sha384", "signer-rsa", RsaPkcs1v15(Sha384)),
        ("s-xades-rsa-sha512", "signer-rsa", RsaPkcs1v15(Sha512)),
        ("s-xades-rsa-pss-sha256", "signer-rsa", RsaPss(Sha256)),
        ("s-xades-rsa-pss-sha512", "signer-rsa", RsaPss(Sha512)),
        ("s-xades-ecdsa-sha256", "signer-ecdsa", Ecdsa(Sha256)),
        (
            "s-xades-ecdsa-p384-sha384",
            "signer-ecdsa-p384",
            Ecdsa(Sha384),
        ),
        (
            "s-xades-ecdsa-p521-sha512",
            "signer-ecdsa-p521",
            Ecdsa(Sha512),
        ),
    ] {
        let bytes = container("content.txt", signer, algorithm, &Options::default(), None);
        check(case, &bytes);
    }
}

#[test]
fn every_property_matches_its_golden_vector() {
    let policy = ExplicitPolicy::new(
        POLICY_OID,
        PolicyHashAlgorithm::Digest(DigestAlgorithm::Sha256),
        vec![0x5a; 32],
    );
    for (case, options) in [
        (
            "s-xades-commitment",
            Options::default()
                .commitment_type(CommitmentTypeIndication::new(CommitmentType::ProofOfOrigin)),
        ),
        (
            "s-xades-role",
            Options::default().signer_attributes(SignerAttributesV2::claimed_roles(["supplier"])),
        ),
        (
            "s-xades-place",
            Options::default()
                .production_place(SignerLocation::new().locality("Madrid").country("ES")),
        ),
        (
            "s-xades-policy",
            Options::default().signature_policy(policy),
        ),
    ] {
        let bytes = container("content.txt", "signer-rsa", RSA_SHA256, &options, None);
        check(case, &bytes);
    }
}

#[test]
fn a_content_time_stamp_matches_its_golden_vector() {
    let token = common::time_stamp_request("content")
        .check(&common::read("tsa/content.tsr"))
        .unwrap();
    let bytes = container(
        "content.txt",
        "signer-rsa",
        RSA_SHA256,
        &Options::default(),
        Some(&token),
    );
    check("s-xades-content-time-stamp", &bytes);
}

#[test]
fn a_difficult_name_matches_its_golden_vector() {
    let bytes = container(
        "ñandú 100%.txt",
        "signer-rsa",
        RSA_SHA256,
        &Options::default(),
        None,
    );
    check("s-xades-difficult-name", &bytes);
}

/// The container of `s-xades-rsa-sha256` rebuilt with one part changed, which DSS must fail.
#[test]
fn tampered_copies_match_their_golden_vectors() {
    let bytes = container(
        "content.txt",
        "signer-rsa",
        RSA_SHA256,
        &Options::default(),
        None,
    );
    let container = Container::open(&bytes).unwrap();
    let content = container.data_objects()[0].content().to_vec();
    let signature = container.signature_files()[0].bytes().to_vec();
    let rebuild = |mimetype: &[u8], content: &[u8], signature: &[u8]| {
        Zip::new(vec![
            Item::stored("mimetype", mimetype),
            Item::deflated("content.txt", content),
            Item::deflated("META-INF/signatures.xml", signature),
        ])
        .bytes()
    };
    let mimetype = b"application/vnd.etsi.asic-s+zip";
    let mut other_content = content.clone();
    other_content[0] ^= 1;
    let text = String::from_utf8(signature.clone()).unwrap();
    let at = text.find("<ds:SignatureValue").unwrap();
    let at = at + text[at..].find('>').unwrap() + 1;
    let mut other_signature = signature.clone();
    other_signature[at] = if other_signature[at] == b'A' {
        b'B'
    } else {
        b'A'
    };
    for (case, tampered) in [
        (
            "s-xades-tampered-mimetype",
            rebuild(b"application/vnd.etsi.asic-e+zip", &content, &signature),
        ),
        (
            "s-xades-tampered-data-object",
            rebuild(mimetype, &other_content, &signature),
        ),
        (
            "s-xades-tampered-signature",
            rebuild(mimetype, &content, &other_signature),
        ),
    ] {
        common::assert_golden(&format!("asic/{case}.asics"), &tampered);
    }
}
