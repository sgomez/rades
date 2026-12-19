//! `sigPId` and `sigPSt`: written by `jades::sign`, read back typed and raw.

use crate::common;

use base64ct::{Base64, Base64UrlUnpadded, Encoding as _};
use rades::jades::{Encoding, Jws, Options, Payload, Serialization};
use rades::{
    DigestAlgorithm, DocSpecification, Error, ExplicitPolicy, PolicyDocument, PolicyHashAlgorithm,
    PolicyIdentifier, PolicyQualifier, SignatureAlgorithm, SignaturePolicyStore, SignatureValue,
    SigningTime, UserNotice,
};
use sha2::Digest as _;

const PAYLOAD: &[u8] = b"Hello, JAdES!\n";
const POLICY_DOCUMENT: &[u8] = b"rades JAdES signature policy\n";
const TIME: u64 = 1_792_584_000;
const ES256: SignatureAlgorithm = SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256);
const SHA256: &str = "S256";
const OID: &str = "1.2.3.4.5.6";
const SPEC: &str = "1.2.3.4.5.7";
const URI: &str = "https://example.test/policy";

fn oid(text: &str) -> der::asn1::ObjectIdentifier {
    text.parse().unwrap()
}

fn hash() -> Vec<u8> {
    sha2::Sha256::digest(POLICY_DOCUMENT).to_vec()
}

fn policy(identifier: impl Into<PolicyIdentifier>) -> ExplicitPolicy {
    ExplicitPolicy::new(
        identifier,
        PolicyHashAlgorithm::Digest(DigestAlgorithm::Sha256),
        hash(),
    )
}

fn store() -> SignaturePolicyStore {
    SignaturePolicyStore::new(
        DocSpecification::Oid(oid(SPEC)),
        PolicyDocument::Encoded(POLICY_DOCUMENT.to_vec()),
    )
}

fn sign(serialization: Serialization, options: &Options) -> Result<Vec<u8>, Error> {
    let pending = rades::jades::sign(
        Payload::Attached(PAYLOAD),
        serialization,
        &common::certificate("signer-ecdsa"),
        ES256,
        SigningTime::from_unix_seconds(TIME).unwrap(),
        options,
    )?;
    let value = common::sign_ecdsa_der("signer-ecdsa", &pending.data_to_sign()[0]);
    pending.complete(&[SignatureValue::new(value)])
}

fn signed(serialization: Serialization, options: &Options) -> Jws {
    Jws::open(&sign(serialization, options).unwrap()).unwrap()
}

fn b64url(bytes: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(bytes)
}

/// A compact JWS with the protected header `header`; its signature is not a valid one.
fn compact(header: &str) -> Vec<u8> {
    format!(
        "{}.{}.{}",
        b64url(header.as_bytes()),
        b64url(PAYLOAD),
        b64url(b"x")
    )
    .into_bytes()
}

/// A flattened JWS whose unprotected header holds the `etsiU` component `component`.
fn flattened_with_store(component: &str) -> Vec<u8> {
    format!(
        r#"{{"payload":"{}","protected":"{}","header":{{"etsiU":["{}"]}},"signature":"{}"}}"#,
        b64url(PAYLOAD),
        b64url(br#"{"alg":"ES256","iat":1792584000}"#),
        b64url(component.as_bytes()),
        b64url(b"x"),
    )
    .into_bytes()
}

fn id(text: &str) -> String {
    format!(r#""id":{{"id":"{text}"}}"#)
}

fn digest_members() -> String {
    format!(r#""digAlg":"{SHA256}","digVal":"{}""#, b64url(&hash()))
}

fn raw<'a>(jws: &'a Jws, name: &str) -> &'a str {
    std::str::from_utf8(jws.signatures()[0].header_member(name).unwrap()).unwrap()
}

#[test]
fn a_policy_by_oid_is_written_as_a_urn_with_its_hash() {
    let options = Options::default().signature_policy(policy(oid(OID)));
    for serialization in [
        Serialization::Compact,
        Serialization::Flattened,
        Serialization::General,
    ] {
        let jws = signed(serialization, &options);
        assert_eq!(
            raw(&jws, "sigPId"),
            format!("{{{},{}}}", id(&format!("urn:oid:{OID}")), digest_members()),
            "{serialization:?}"
        );
        assert_eq!(
            jws.signatures()[0].signature_policy(),
            Some(policy(oid(OID))),
            "{serialization:?}"
        );
    }
}

#[test]
fn a_policy_by_uri_is_written_as_the_uri() {
    let given = policy(PolicyIdentifier::Uri(URI.to_owned()));
    let jws = signed(
        Serialization::Compact,
        &Options::default().signature_policy(given.clone()),
    );
    assert_eq!(
        raw(&jws, "sigPId"),
        format!("{{{},{}}}", id(URI), digest_members())
    );
    assert_eq!(jws.signatures()[0].signature_policy(), Some(given));
}

#[test]
fn a_policy_by_both_is_a_urn_with_the_uri_as_a_qualifier() {
    let given = policy(PolicyIdentifier::Both {
        oid: oid(OID),
        uri: URI.to_owned(),
    });
    let jws = signed(
        Serialization::Flattened,
        &Options::default().signature_policy(given.clone()),
    );
    assert_eq!(
        raw(&jws, "sigPId"),
        format!(
            r#"{{{},{},"sigPQuals":[{{"spURI":"{URI}"}}]}}"#,
            id(&format!("urn:oid:{OID}")),
            digest_members()
        )
    );
    assert_eq!(jws.signatures()[0].signature_policy(), Some(given));
}

#[test]
fn a_qualifier_spuri_the_policy_has_already_is_not_repeated() {
    let given = policy(PolicyIdentifier::Both {
        oid: oid(OID),
        uri: URI.to_owned(),
    })
    .qualifier(PolicyQualifier::Spuri(URI.to_owned()));
    let jws = signed(
        Serialization::Compact,
        &Options::default().signature_policy(given),
    );
    assert_eq!(raw(&jws, "sigPId").matches("spURI").count(), 1);
}

#[test]
fn the_document_specification_qualifier_is_written_and_read() {
    let given = policy(oid(OID)).qualifier(PolicyQualifier::DocSpecification(
        DocSpecification::Oid(oid(SPEC)),
    ));
    let jws = signed(
        Serialization::Compact,
        &Options::default().signature_policy(given.clone()),
    );
    assert!(raw(&jws, "sigPId").ends_with(&format!(
        r#""sigPQuals":[{{"spDSpec":{{"id":"urn:oid:{SPEC}"}}}}]}}"#
    )));
    assert_eq!(jws.signatures()[0].signature_policy(), Some(given));
}

#[test]
fn a_user_notice_cannot_be_written() {
    let given = policy(oid(OID)).qualifier(PolicyQualifier::UserNotice(UserNotice {
        notice_ref: None,
        explicit_text: None,
    }));
    let error = sign(
        Serialization::Compact,
        &Options::default().signature_policy(given),
    )
    .unwrap_err();
    assert!(matches!(error, Error::PolicyQualifierNotInJades { .. }));
}

#[test]
fn a_hash_of_the_wrong_length_is_refused() {
    let given = ExplicitPolicy::new(
        oid(OID),
        PolicyHashAlgorithm::Digest(DigestAlgorithm::Sha256),
        vec![1; 20],
    );
    let error = sign(
        Serialization::Compact,
        &Options::default().signature_policy(given),
    )
    .unwrap_err();
    assert!(matches!(error, Error::PolicyHashLength { .. }));
}

#[test]
fn a_zero_hash_leaves_the_digest_out() {
    let given = ExplicitPolicy::new(
        oid(OID),
        PolicyHashAlgorithm::Digest(DigestAlgorithm::Sha256),
        vec![0; 32],
    );
    let jws = signed(
        Serialization::Compact,
        &Options::default().signature_policy(given),
    );
    assert_eq!(
        raw(&jws, "sigPId"),
        format!("{{{}}}", id(&format!("urn:oid:{OID}")))
    );
    assert_eq!(jws.signatures()[0].signature_policy(), None);
}

#[test]
fn a_sha1_policy_is_refused_for_want_of_an_identifier() {
    let given = ExplicitPolicy::new(oid(OID), PolicyHashAlgorithm::Sha1, vec![7; 20]);
    let error = sign(
        Serialization::Compact,
        &Options::default().signature_policy(given),
    )
    .unwrap_err();
    assert!(matches!(error, Error::PolicyHashNotInJades { .. }));
}

#[test]
fn every_digest_algorithm_has_its_identifier() {
    for (digest, id, len) in [
        (DigestAlgorithm::Sha384, "S384", 48),
        (DigestAlgorithm::Sha512, "S512", 64),
        (DigestAlgorithm::Sha3_256, "S3-256", 32),
        (DigestAlgorithm::Sha3_384, "S3-384", 48),
        (DigestAlgorithm::Sha3_512, "S3-512", 64),
    ] {
        let given =
            ExplicitPolicy::new(oid(OID), PolicyHashAlgorithm::Digest(digest), vec![9; len]);
        let jws = signed(
            Serialization::Compact,
            &Options::default().signature_policy(given.clone()),
        );
        assert!(
            raw(&jws, "sigPId").contains(&format!(r#""digAlg":"{id}""#)),
            "{id}"
        );
        assert_eq!(jws.signatures()[0].signature_policy(), Some(given), "{id}");
    }
}

#[test]
fn the_store_goes_into_etsiu_as_a_base64url_component() {
    let options = Options::default()
        .signature_policy(policy(oid(OID)))
        .signature_policy_store(store());
    for serialization in [Serialization::Flattened, Serialization::General] {
        let jws = signed(serialization, &options);
        let signature = &jws.signatures()[0];
        let [component] = signature.components() else {
            panic!("{serialization:?}: one component expected");
        };
        assert_eq!(component.name(), Some("sigPSt"), "{serialization:?}");
        assert_eq!(component.encoding(), Encoding::Base64Url);
        assert_eq!(
            std::str::from_utf8(component.json()).unwrap(),
            format!(
                r#"{{"sigPSt":{{"sigPolDoc":"{}","spDSpec":{{"id":"urn:oid:{SPEC}"}}}}}}"#,
                b64url(POLICY_DOCUMENT)
            ),
            "{serialization:?}"
        );
        assert_eq!(signature.signature_policy_store(), Some(store()));
    }
}

#[test]
fn a_local_uri_store_is_written_as_sigpollocaluri() {
    let given = SignaturePolicyStore::new(
        DocSpecification::Uri("https://example.test/spec".to_owned()),
        PolicyDocument::LocalUri("file:///policies/p.xml".to_owned()),
    );
    let jws = signed(
        Serialization::Flattened,
        &Options::default()
            .signature_policy(policy(oid(OID)))
            .signature_policy_store(given.clone()),
    );
    let signature = &jws.signatures()[0];
    assert_eq!(
        std::str::from_utf8(signature.components()[0].json()).unwrap(),
        r#"{"sigPSt":{"sigPolLocalURI":"file:///policies/p.xml","spDSpec":{"id":"https://example.test/spec"}}}"#
    );
    assert_eq!(signature.signature_policy_store(), Some(given));
}

#[test]
fn a_store_without_a_policy_is_refused() {
    let error = sign(
        Serialization::Flattened,
        &Options::default().signature_policy_store(store()),
    )
    .unwrap_err();
    assert!(matches!(error, Error::UnknownPolicyHash));
}

#[test]
fn a_store_whose_policy_has_no_digest_is_refused() {
    let zero = ExplicitPolicy::new(
        oid(OID),
        PolicyHashAlgorithm::Digest(DigestAlgorithm::Sha256),
        vec![0; 32],
    );
    let error = sign(
        Serialization::Flattened,
        &Options::default()
            .signature_policy(zero)
            .signature_policy_store(store()),
    )
    .unwrap_err();
    assert!(matches!(error, Error::UnknownPolicyHash));
}

#[test]
fn a_store_of_another_document_is_refused() {
    let other = SignaturePolicyStore::new(
        DocSpecification::Oid(oid(SPEC)),
        PolicyDocument::Encoded(b"another document".to_vec()),
    );
    let error = sign(
        Serialization::Flattened,
        &Options::default()
            .signature_policy(policy(oid(OID)))
            .signature_policy_store(other),
    )
    .unwrap_err();
    assert!(matches!(error, Error::PolicyDocumentMismatch));
}

#[test]
fn a_store_in_a_compact_jws_is_refused() {
    let error = sign(
        Serialization::Compact,
        &Options::default()
            .signature_policy(policy(oid(OID)))
            .signature_policy_store(store()),
    )
    .unwrap_err();
    assert!(matches!(
        error,
        Error::UnprotectedHeaderInCompact {
            attribute: "sigPSt"
        }
    ));
}

#[test]
fn the_digest_and_the_document_are_read_in_either_alphabet() {
    let digest = hash();
    let (standard, url) = (Base64::encode_string(&digest), b64url(&digest));
    assert_ne!(standard, url, "the vector must tell the alphabets apart");
    for text in [&standard, &url] {
        let header = format!(
            r#"{{"alg":"ES256","sigPId":{{{},"digAlg":"{SHA256}","digVal":"{text}"}}}}"#,
            id(&format!("urn:oid:{OID}"))
        );
        let jws = Jws::open(&compact(&header)).unwrap();
        assert_eq!(
            jws.signatures()[0].signature_policy(),
            Some(policy(oid(OID))),
            "{text}"
        );
    }
    let document = [0xfb, 0xff, 0xfe, 0xff];
    let (standard, url) = (Base64::encode_string(&document), b64url(&document));
    assert_ne!(standard, url);
    for text in [&standard, &url] {
        let component =
            format!(r#"{{"sigPSt":{{"sigPolDoc":"{text}","spDSpec":{{"id":"urn:oid:{SPEC}"}}}}}}"#);
        let jws = Jws::open(&flattened_with_store(&component)).unwrap();
        assert_eq!(
            jws.signatures()[0].signature_policy_store(),
            Some(SignaturePolicyStore::new(
                DocSpecification::Oid(oid(SPEC)),
                PolicyDocument::Encoded(document.to_vec())
            )),
            "{text}"
        );
    }
}

#[test]
fn a_value_in_neither_alphabet_is_raw_only() {
    let mixed = format!("{}+_", &b64url(&hash())[..40]);
    let header = format!(
        r#"{{"alg":"ES256","sigPId":{{{},"digAlg":"{SHA256}","digVal":"{mixed}"}}}}"#,
        id(&format!("urn:oid:{OID}"))
    );
    let jws = Jws::open(&compact(&header)).unwrap();
    let signature = &jws.signatures()[0];
    assert_eq!(signature.signature_policy(), None);
    assert!(signature.header_member("sigPId").is_some());

    let component = r#"{"sigPSt":{"sigPolDoc":"a+b_","spDSpec":{"id":"urn:oid:1.2.3"}}}"#;
    let jws = Jws::open(&flattened_with_store(component)).unwrap();
    let signature = &jws.signatures()[0];
    assert_eq!(signature.signature_policy_store(), None);
    assert_eq!(signature.components()[0].name(), Some("sigPSt"));
}

#[test]
fn a_policy_that_the_shared_type_cannot_hold_is_raw_only() {
    for extra in [
        r#","digPSp":true"#,
        r#","sigPQuals":[{"spUserNotice":{"explText":"x"}}]"#,
    ] {
        let header = format!(
            r#"{{"alg":"ES256","sigPId":{{{},{}{extra}}}}}"#,
            id(&format!("urn:oid:{OID}")),
            digest_members()
        );
        let jws = Jws::open(&compact(&header)).unwrap();
        assert_eq!(jws.signatures()[0].signature_policy(), None, "{extra}");
    }
    let header = format!(
        r#"{{"alg":"ES256","sigPId":{{"id":{{"id":"urn:oid:{OID}","desc":"d"}},{}}}}}"#,
        digest_members()
    );
    let jws = Jws::open(&compact(&header)).unwrap();
    assert_eq!(jws.signatures()[0].signature_policy(), None);
}

#[test]
fn a_jws_without_the_attributes_reads_none() {
    let jws = signed(Serialization::Compact, &Options::default());
    assert_eq!(jws.signatures()[0].signature_policy(), None);
    assert_eq!(jws.signatures()[0].signature_policy_store(), None);
}

#[test]
fn a_store_goes_with_a_detached_payload_and_an_unencoded_one() {
    let options = Options::default()
        .signature_policy(policy(oid(OID)))
        .signature_policy_store(store())
        .unencoded_payload();
    for payload in [Payload::Detached(PAYLOAD), Payload::Attached(PAYLOAD)] {
        let pending = rades::jades::sign(
            payload,
            Serialization::General,
            &common::certificate("signer-ecdsa"),
            ES256,
            SigningTime::from_unix_seconds(TIME).unwrap(),
            &options,
        )
        .unwrap();
        let value = common::sign_ecdsa_der("signer-ecdsa", &pending.data_to_sign()[0]);
        let bytes = pending.complete(&[SignatureValue::new(value)]).unwrap();
        let jws = Jws::open(&bytes).unwrap();
        let signature = &jws.signatures()[0];
        assert_eq!(signature.signature_policy(), Some(policy(oid(OID))));
        assert_eq!(signature.signature_policy_store(), Some(store()));
    }
}
