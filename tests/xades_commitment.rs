//! XAdES commitment types: the URI alone, and the refusals before any data to sign.

mod common;

use rades::xades::{self, Options};
use rades::{
    CommitmentQualifier, CommitmentType, CommitmentTypeIndication, DigestAlgorithm, Error,
    ObjectIdentifier, OtherCommitmentType, SignatureAlgorithm, SigningTime,
};

const RSA_SHA256: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);

fn sign(options: &Options) -> Result<String, Error> {
    let pending = xades::sign_enveloping(
        b"hello",
        "text/plain",
        &common::certificate("signer-rsa"),
        RSA_SHA256,
        SigningTime::from_unix_seconds(1_792_584_000).unwrap(),
        options,
    )?;
    let value = common::sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
    Ok(String::from_utf8(pending.complete(&[value]).unwrap()).unwrap())
}

fn indication(uri: &str) -> String {
    format!(
        "<xades:CommitmentTypeIndication><xades:CommitmentTypeId><xades:Identifier>{uri}\
         </xades:Identifier></xades:CommitmentTypeId><xades:AllSignedDataObjects>\
         </xades:AllSignedDataObjects></xades:CommitmentTypeIndication>"
    )
}

#[test]
fn each_named_type_is_written_by_its_uri_alone_after_the_data_object_formats() {
    let named = [
        (CommitmentType::ProofOfOrigin, "ProofOfOrigin"),
        (CommitmentType::ProofOfReceipt, "ProofOfReceipt"),
        (CommitmentType::ProofOfDelivery, "ProofOfDelivery"),
        (CommitmentType::ProofOfSender, "ProofOfSender"),
        (CommitmentType::ProofOfApproval, "ProofOfApproval"),
        (CommitmentType::ProofOfCreation, "ProofOfCreation"),
    ];
    for (commitment, name) in named {
        let options = Options::default().commitment_type(CommitmentTypeIndication::new(commitment));
        let xml = sign(&options).unwrap();
        let expected = format!(
            "</xades:DataObjectFormat>{}</xades:SignedDataObjectProperties>",
            indication(&format!("http://uri.etsi.org/01903/v1.2.2#{name}"))
        );
        assert!(xml.contains(&expected), "{name}: {xml}");
    }
}

#[test]
fn another_type_by_uri_is_written_and_escaped() {
    let other = OtherCommitmentType::from_uri("urn:example:a&b");
    let options = Options::default()
        .commitment_type(CommitmentTypeIndication::new(CommitmentType::Other(other)));
    assert!(
        sign(&options)
            .unwrap()
            .contains(&indication("urn:example:a&amp;b"))
    );
}

#[test]
fn several_types_are_written_in_order() {
    let options = Options::default()
        .commitment_type(CommitmentTypeIndication::new(CommitmentType::ProofOfSender))
        .commitment_type(CommitmentTypeIndication::new(CommitmentType::ProofOfOrigin));
    let xml = sign(&options).unwrap();
    let sender = xml.find("#ProofOfSender").unwrap();
    let origin = xml.find("#ProofOfOrigin").unwrap();
    assert!(sender < origin);
}

#[test]
fn the_commitment_is_signed_with_the_properties() {
    let plain = sign(&Options::default()).unwrap();
    let options = Options::default()
        .commitment_type(CommitmentTypeIndication::new(CommitmentType::ProofOfOrigin));
    let signed = sign(&options).unwrap();
    assert!(!plain.contains("CommitmentTypeIndication"));
    let (inside, _) = signed.split_once("</xades:SignedProperties>").unwrap();
    assert!(inside.contains("CommitmentTypeIndication"));
}

#[test]
fn a_type_with_an_oid_alone_is_refused_before_any_data_to_sign() {
    let oid = ObjectIdentifier::new_unwrap("1.2.3.4");
    let commitment = CommitmentType::Other(OtherCommitmentType::from_oid(oid));
    let options = Options::default().commitment_type(CommitmentTypeIndication::new(commitment));
    assert_eq!(sign(&options).unwrap_err(), Error::CommitmentTypeWithoutUri);
}

#[test]
fn a_qualifier_is_refused_before_any_data_to_sign() {
    let oid = ObjectIdentifier::new_unwrap("1.2.3.4");
    for qualifier in [
        CommitmentQualifier::new(oid),
        CommitmentQualifier::new(oid).value(vec![0x05, 0x00]),
    ] {
        let options = Options::default().commitment_type(
            CommitmentTypeIndication::new(CommitmentType::ProofOfOrigin).qualifier(qualifier),
        );
        assert_eq!(
            sign(&options).unwrap_err(),
            Error::CommitmentQualifierInXades
        );
    }
}

#[test]
fn a_type_with_both_an_oid_and_a_uri_is_written_by_its_uri() {
    let other = OtherCommitmentType::from_oid(ObjectIdentifier::new_unwrap("1.2.3.4"))
        .with_uri("urn:example:both");
    let options = Options::default()
        .commitment_type(CommitmentTypeIndication::new(CommitmentType::Other(other)));
    assert!(
        sign(&options)
            .unwrap()
            .contains(&indication("urn:example:both"))
    );
}
