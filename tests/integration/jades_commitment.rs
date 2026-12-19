//! `srCms` (TS 119 182-1, section 5.2.3): commitment types signed and read back as the shared
//! `CommitmentTypeIndication`.

use crate::common;

use base64ct::{Base64UrlUnpadded, Encoding as _};
use der::asn1::ObjectIdentifier;
use rades::jades::{self, Jws, Options, Payload, Serialization};
use rades::{
    CommitmentQualifier, CommitmentType, CommitmentTypeIndication, DigestAlgorithm, Error,
    OtherCommitmentType, SignatureAlgorithm, SigningTime,
};

const TIME: u64 = 1_792_584_000;
const RS256: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);

fn sign(options: &Options) -> Result<Vec<u8>, Error> {
    let pending = jades::sign(
        Payload::Attached(b"Hello, JAdES!\n"),
        Serialization::Compact,
        &common::certificate("signer-rsa"),
        RS256,
        SigningTime::from_unix_seconds(TIME).unwrap(),
        options,
    )?;
    let value = common::sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
    pending.complete(&[value])
}

fn none() -> Vec<CommitmentTypeIndication> {
    Vec::new()
}

fn srcms(jws: &Jws) -> String {
    String::from_utf8(jws.signatures()[0].header_member("srCms").unwrap().to_vec()).unwrap()
}

#[test]
fn one_commitment_type_is_written_by_its_uri_and_read_back() {
    let options =
        Options::default().commitment(CommitmentTypeIndication::new(CommitmentType::ProofOfOrigin));
    let jws = Jws::open(&sign(&options).unwrap()).unwrap();
    assert_eq!(
        srcms(&jws),
        r#"[{"commId":{"id":"http://uri.etsi.org/01903/v1.2.2#ProofOfOrigin"}}]"#
    );
    assert_eq!(
        jws.signatures()[0].commitments(),
        vec![CommitmentTypeIndication::new(CommitmentType::ProofOfOrigin)]
    );
}

#[test]
fn several_commitment_types_keep_their_order() {
    let other = CommitmentType::Other(OtherCommitmentType::from_uri("https://example.test/c"));
    let options = Options::default()
        .commitment(CommitmentTypeIndication::new(
            CommitmentType::ProofOfApproval,
        ))
        .commitment(CommitmentTypeIndication::new(other.clone()));
    let jws = Jws::open(&sign(&options).unwrap()).unwrap();
    assert_eq!(
        srcms(&jws),
        r#"[{"commId":{"id":"http://uri.etsi.org/01903/v1.2.2#ProofOfApproval"}},{"commId":{"id":"https://example.test/c"}}]"#
    );
    assert_eq!(
        jws.signatures()[0].commitments(),
        vec![
            CommitmentTypeIndication::new(CommitmentType::ProofOfApproval),
            CommitmentTypeIndication::new(other),
        ]
    );
}

#[test]
fn a_type_with_an_oid_alone_is_written_as_a_urn() {
    let oid = ObjectIdentifier::new_unwrap("1.2.3.4.5");
    let other = CommitmentType::Other(OtherCommitmentType::from_oid(oid));
    let options = Options::default().commitment(CommitmentTypeIndication::new(other.clone()));
    let jws = Jws::open(&sign(&options).unwrap()).unwrap();
    assert_eq!(srcms(&jws), r#"[{"commId":{"id":"urn:oid:1.2.3.4.5"}}]"#);
    assert_eq!(
        jws.signatures()[0].commitments(),
        vec![CommitmentTypeIndication::new(other)]
    );
}

#[test]
fn a_qualifier_is_refused() {
    let qualified = CommitmentTypeIndication::new(CommitmentType::ProofOfOrigin).qualifier(
        CommitmentQualifier::new(ObjectIdentifier::new_unwrap("1.2.3")),
    );
    let error = sign(&Options::default().commitment(qualified)).unwrap_err();
    assert!(matches!(error, Error::JwsCommitmentQualifier), "{error:?}");
}

#[test]
fn no_commitment_leaves_srcms_out() {
    let jws = Jws::open(&sign(&Options::default()).unwrap()).unwrap();
    assert_eq!(jws.signatures()[0].header_member("srCms"), None);
    assert_eq!(jws.signatures()[0].commitments(), none());
}

fn opened(header: &str) -> Jws {
    let text = format!(
        "{}.{}.{}",
        Base64UrlUnpadded::encode_string(header.as_bytes()),
        Base64UrlUnpadded::encode_string(b"x"),
        Base64UrlUnpadded::encode_string(b"v")
    );
    Jws::open(text.as_bytes()).unwrap()
}

#[test]
fn desc_and_docs_do_not_stop_a_commitment_from_converting() {
    let jws = opened(
        r#"{"alg":"RS256","srCms":[{"commId":{"id":"http://uri.etsi.org/01903/v1.2.2#ProofOfOrigin","desc":"Proof of origin","docs":["https://example.test/d"]}}]}"#,
    );
    assert_eq!(
        jws.signatures()[0].commitments(),
        vec![CommitmentTypeIndication::new(CommitmentType::ProofOfOrigin)]
    );
}

#[test]
fn what_does_not_convert_without_loss_stays_raw() {
    for srcms in [
        r#"[{"commId":{"id":"https://example.test/c"},"qualifiers":[{"val":"x"}]}]"#,
        r#"[{"commId":{"id":"https://example.test/c"}},{"commId":{}}]"#,
        r#"[{"commId":{"id":"urn:oid:not-an-oid"}}]"#,
        r#"{"commId":{"id":"https://example.test/c"}}"#,
    ] {
        let jws = opened(&format!(r#"{{"alg":"RS256","srCms":{srcms}}}"#));
        let signature = &jws.signatures()[0];
        assert_eq!(signature.commitments(), none(), "{srcms}");
        assert_eq!(signature.header_member("srCms"), Some(srcms.as_bytes()));
    }
}
