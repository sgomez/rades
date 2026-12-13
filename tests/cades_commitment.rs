//! The `commitment-type-indication` attribute (EN 319 122-1, section 5.2.3).

mod common;

use common::cms::{children, resigned, tlv};
use der::asn1::{ObjectIdentifier, SetOfVec};
use der::{Decode, Encode};
use rades::cades::{self, Content, Options};
use rades::{
    CommitmentQualifier, CommitmentType, CommitmentTypeIndication, DigestAlgorithm,
    SignatureAlgorithm, SigningTime,
};
use sha2::Digest;
use x509_cert::attr::Attribute;

const RSA_SHA256: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);
const SIGNING_TIME: u64 = 1_792_584_000;
const ID_COMMITMENT_TYPE: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.16");
const OTHER: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.3.4.5");

fn pending(content: Content<'_>, options: &Options) -> cades::PendingSignature {
    cades::sign(
        content,
        &common::certificate("signer-rsa"),
        RSA_SHA256,
        SigningTime::from_unix_seconds(SIGNING_TIME).unwrap(),
        options,
    )
    .unwrap()
}

fn signature(content: Content<'_>, options: &Options) -> Vec<u8> {
    let pending = pending(content, options);
    let value = common::sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
    pending.complete(&[value]).unwrap()
}

fn indication_der(options: &Options) -> Option<Vec<u8>> {
    let content = common::read("cades/content.txt");
    let pending = pending(Content::Detached(&content), options);
    let attributes = SetOfVec::<Attribute>::from_der(pending.data_to_sign()[0].bytes()).unwrap();
    let attribute = attributes.iter().find(|a| a.oid == ID_COMMITMENT_TYPE)?;
    assert_eq!(attribute.values.len(), 1);
    Some(attribute.values.get(0).unwrap().to_der().unwrap())
}

fn tampered(signature: &[u8]) -> Vec<u8> {
    let mut signature = signature.to_vec();
    let at = signature
        .windows(10)
        .position(|w| w == b"2610211200")
        .unwrap()
        + 3;
    signature[at] = b'1';
    signature
}

fn with(indication: CommitmentTypeIndication) -> Options {
    Options::default().commitment_type(indication)
}

#[test]
fn a_type_alone_is_a_sequence_with_its_identifier() {
    let der = indication_der(&with(CommitmentTypeIndication::new(
        CommitmentType::ProofOfOrigin,
    )));
    let expected = b"\x30\x0d\x06\x0b\x2a\x86\x48\x86\xf7\x0d\x01\x09\x10\x06\x01";
    assert_eq!(der.as_deref(), Some(&expected[..]));
}

#[test]
fn the_named_types_are_those_of_ts_119_172_1_annex_b() {
    let named = [
        (CommitmentType::ProofOfOrigin, "1.2.840.113549.1.9.16.6.1"),
        (CommitmentType::ProofOfReceipt, "1.2.840.113549.1.9.16.6.2"),
        (CommitmentType::ProofOfDelivery, "1.2.840.113549.1.9.16.6.3"),
        (CommitmentType::ProofOfSender, "1.2.840.113549.1.9.16.6.4"),
        (CommitmentType::ProofOfApproval, "1.2.840.113549.1.9.16.6.5"),
        (CommitmentType::ProofOfCreation, "1.2.840.113549.1.9.16.6.6"),
    ];
    for (commitment, oid) in named {
        let der = indication_der(&with(CommitmentTypeIndication::new(commitment))).unwrap();
        let decoded = CommitmentTypeIndication::from_der(&der).unwrap();
        assert_eq!(decoded.commitment_type(), commitment);
        assert_eq!(commitment.oid().to_string(), oid);
    }
}

#[test]
fn any_other_oid_is_accepted() {
    let der = indication_der(&with(CommitmentTypeIndication::new(CommitmentType::Other(
        OTHER,
    ))))
    .unwrap();
    assert_eq!(der, b"\x30\x06\x06\x04\x2a\x03\x04\x05");
}

#[test]
fn qualifiers_keep_the_order_given() {
    let indication = CommitmentTypeIndication::new(CommitmentType::ProofOfApproval)
        .qualifier(CommitmentQualifier::new(ObjectIdentifier::new_unwrap(
            "1.2.3.9",
        )))
        .qualifier(
            CommitmentQualifier::new(ObjectIdentifier::new_unwrap("1.2.3.1"))
                .value(b"\x0c\x01x".to_vec()),
        );
    let der = indication_der(&with(indication)).unwrap();
    let expected: Vec<u8> = [
        &b"\x30\x20\x06\x0b\x2a\x86\x48\x86\xf7\x0d\x01\x09\x10\x06\x05"[..],
        b"\x30\x11",
        b"\x30\x05\x06\x03\x2a\x03\x09",
        b"\x30\x08\x06\x03\x2a\x03\x01\x0c\x01x",
    ]
    .concat();
    assert_eq!(der, expected);
}

#[test]
fn an_indication_exposes_its_qualifiers() {
    let bare = CommitmentQualifier::new(OTHER);
    let valued = bare.clone().value(b"\x0c\x01x".to_vec());
    assert_eq!(bare.value_der(), None);
    assert_eq!(valued.value_der(), Some(&b"\x0c\x01x"[..]));
    let indication = CommitmentTypeIndication::new(CommitmentType::ProofOfOrigin)
        .qualifier(bare.clone())
        .qualifier(valued.clone());
    assert_eq!(indication.qualifiers(), [bare, valued]);
}

#[test]
fn a_qualifier_value_that_is_not_der_is_refused() {
    let indication = CommitmentTypeIndication::new(CommitmentType::ProofOfOrigin)
        .qualifier(CommitmentQualifier::new(OTHER).value(b"\x0c\x05x".to_vec()));
    let content = common::read("cades/content.txt");
    let result = cades::sign(
        Content::Detached(&content),
        &common::certificate("signer-rsa"),
        RSA_SHA256,
        SigningTime::from_unix_seconds(SIGNING_TIME).unwrap(),
        &with(indication),
    );
    assert!(result.is_err());
}

#[test]
fn the_attribute_appears_only_when_set() {
    assert_eq!(indication_der(&Options::default()), None);
}

#[test]
fn decoding_returns_the_type_and_its_qualifiers() {
    let indication = CommitmentTypeIndication::new(CommitmentType::Other(OTHER))
        .qualifier(CommitmentQualifier::new(ObjectIdentifier::new_unwrap(
            "1.2.3.9",
        )))
        .qualifier(
            CommitmentQualifier::new(ObjectIdentifier::new_unwrap("1.2.3.1"))
                .value(b"\x0c\x01x".to_vec()),
        );
    let content = common::read("cades/content.txt");
    let bytes = signature(Content::Detached(&content), &with(indication.clone()));
    let decoded = cades::decode(&bytes).unwrap();
    assert_eq!(
        decoded.signers()[0].commitment_types(),
        std::slice::from_ref(&indication)
    );
}

#[test]
fn a_signature_without_it_has_no_commitment() {
    let content = common::read("cades/content.txt");
    let bytes = signature(Content::Detached(&content), &Options::default());
    assert_eq!(
        cades::decode(&bytes).unwrap().signers()[0].commitment_types(),
        []
    );
}

#[test]
fn it_works_with_every_content_mode() {
    let content = common::read("cades/content.txt");
    let digest = sha2::Sha256::digest(&content);
    let indication = CommitmentTypeIndication::new(CommitmentType::ProofOfCreation);
    for mode in [
        Content::Detached(&content),
        Content::Attached(&content),
        Content::Digest {
            algorithm: DigestAlgorithm::Sha256,
            digest: &digest,
        },
    ] {
        let bytes = signature(mode, &with(indication.clone()));
        let decoded = cades::decode(&bytes).unwrap();
        assert_eq!(
            decoded.signers()[0].commitment_types(),
            std::slice::from_ref(&indication)
        );
    }
}

#[test]
fn every_commitment_of_the_attribute_is_returned() {
    let commitments = [
        CommitmentType::ProofOfOrigin,
        CommitmentType::ProofOfApproval,
    ]
    .map(CommitmentTypeIndication::new);
    let content = common::read("cades/content.txt");
    let one = signature(Content::Detached(&content), &with(commitments[0].clone()));
    let second = indication_der(&with(commitments[1].clone())).unwrap();
    let both = resigned(&one, |attributes| {
        let oid = ID_COMMITMENT_TYPE.to_der().unwrap();
        let attribute = attributes
            .iter_mut()
            .find(|a| children(a)[0] == oid)
            .unwrap();
        let first = children(&children(attribute)[1]).concat();
        *attribute = tlv(0x30, &[oid, tlv(0x31, &[first, second].concat())].concat());
    });
    let decoded = cades::decode(&both).unwrap();
    assert_eq!(decoded.signers()[0].commitment_types(), commitments);
    common::assert_golden("cades/bb-detached-rsa-sha256-commitments.p7m", &both);
}

#[test]
fn it_matches_the_golden_vectors() {
    let content = common::read("cades/content.txt");
    let options = with(CommitmentTypeIndication::new(
        CommitmentType::ProofOfApproval,
    ));
    common::assert_golden(
        "cades/bb-detached-rsa-sha256-commitment.p7m",
        &signature(Content::Detached(&content), &options),
    );
    let qualified = CommitmentTypeIndication::new(CommitmentType::Other(OTHER))
        .qualifier(CommitmentQualifier::new(ObjectIdentifier::new_unwrap(
            "1.2.3.9",
        )))
        .qualifier(
            CommitmentQualifier::new(ObjectIdentifier::new_unwrap("1.2.3.1"))
                .value(b"\x0c\x01x".to_vec()),
        );
    let qualified = signature(Content::Detached(&content), &with(qualified));
    common::assert_golden(
        "cades/bb-detached-rsa-sha256-commitment-qualified.p7m",
        &qualified,
    );
    common::assert_golden(
        "cades/bb-detached-rsa-sha256-commitment-qualified-tampered.p7m",
        &tampered(&qualified),
    );
}
