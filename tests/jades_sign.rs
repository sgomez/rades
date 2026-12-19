//! JAdES signing through the public API: what it writes, what it refuses, and the bytes it keeps.

mod common;

use common::jades::{entry, flattened, protected};
use rades::cades::SignerPath;
use rades::jades::{
    self, Defect, Jws, Options, Payload, PendingSignature, Reference, Serialization,
};
use rades::time_stamp::TimeStampError;
use rades::{
    CommitmentQualifier, CommitmentType, CommitmentTypeIndication, DigestAlgorithm,
    DocSpecification, Error, ExplicitPolicy, ObjectIdentifier, PolicyDocument, PolicyHashAlgorithm,
    SignatureAlgorithm, SignaturePolicyStore, SignatureValue, SignerLocation, SigningTime,
};

const RS256: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);
const ES256: SignatureAlgorithm = SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256);
const POLICY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.3.4.5.6");

fn time() -> SigningTime {
    SigningTime::from_unix_seconds(1_792_584_000).unwrap()
}

fn sign(
    payload: Payload<'_>,
    serialization: Serialization,
    options: &Options,
) -> Result<PendingSignature, Error> {
    jades::sign(
        payload,
        serialization,
        &common::certificate("signer-rsa"),
        RS256,
        time(),
        options,
    )
}

fn complete(pending: PendingSignature) -> Vec<u8> {
    let values: Vec<SignatureValue> = pending
        .data_to_sign()
        .iter()
        .map(|d| common::sign_rsa_pkcs1("signer-rsa", d))
        .collect();
    pending.complete(&values).unwrap()
}

fn signed(payload: Payload<'_>, serialization: Serialization, options: &Options) -> Vec<u8> {
    complete(sign(payload, serialization, options).unwrap())
}

fn policy() -> ExplicitPolicy {
    use sha2::Digest as _;
    let hash = sha2::Sha256::digest(b"policy").to_vec();
    ExplicitPolicy::new(
        POLICY,
        PolicyHashAlgorithm::Digest(DigestAlgorithm::Sha256),
        hash,
    )
}

#[test]
fn a_signature_reads_back_as_written() {
    let options = Options::default()
        .content_type("application/json")
        .key_identifier(true)
        .signature_policy(policy())
        .commitment_type(CommitmentTypeIndication::new(CommitmentType::ProofOfOrigin))
        .signer_location(SignerLocation::new().locality("Valencia").country("ES"));
    let bytes = signed(Payload::Attached(b"{}"), Serialization::Flattened, &options);
    let jws = Jws::open(&bytes).unwrap();
    assert_eq!(jws.serialization(), Serialization::Flattened);
    assert_eq!(jws.payload(), Some(&b"{}"[..]));
    let signature = &jws.signatures()[0];
    assert!(signature.defects().is_empty(), "{:?}", signature.defects());
    assert_eq!(signature.algorithm(), Some(RS256));
    assert_eq!(
        signature.certificates(),
        [common::certificate_der("signer-rsa")]
    );
    assert_eq!(signature.header("cty"), Some(&br#""json""#[..]));
    assert_eq!(signature.policy().unwrap().id(), "urn:oid:1.2.3.4.5.6");
    assert_eq!(
        signature.commitments()[0].id(),
        CommitmentType::ProofOfOrigin.uri().unwrap()
    );
    assert_eq!(signature.place().unwrap().locality(), Some("Valencia"));
    assert_eq!(
        signature.claimed_time(),
        Some(&jades::ClaimedTime::Iat(1_792_584_000))
    );
}

#[test]
fn the_data_to_sign_is_the_jws_signing_input() {
    let pending = sign(
        Payload::Attached(b"abc"),
        Serialization::Compact,
        &Options::default(),
    )
    .unwrap();
    let input = pending.data_to_sign()[0].bytes().to_vec();
    let jws = complete(pending);
    let dots: Vec<&[u8]> = jws.rsplitn(2, |&b| b == b'.').collect();
    assert_eq!(input, dots[1]);
    assert!(input.ends_with(b".YWJj"));
}

#[test]
fn an_ecdsa_value_is_written_as_r_and_s() {
    let pending = jades::sign(
        Payload::Detached(b"abc"),
        Serialization::Compact,
        &common::certificate("signer-ecdsa"),
        ES256,
        time(),
        &Options::default(),
    )
    .unwrap();
    let value = common::sign_ecdsa("signer-ecdsa", &pending.data_to_sign()[0]);
    let jws = Jws::open(&pending.complete(&[value]).unwrap()).unwrap();
    assert_eq!(jws.signatures()[0].signature_value().len(), 64);
    assert_eq!(jws.payload(), None);
}

#[test]
fn an_algorithm_without_a_jws_name_is_refused() {
    let p256 = common::certificate("signer-ecdsa");
    for algorithm in [
        SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha384),
        SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha3_256),
    ] {
        let refused = jades::sign(
            Payload::Attached(b"a"),
            Serialization::Compact,
            &p256,
            algorithm,
            time(),
            &Options::default(),
        );
        assert_eq!(refused.unwrap_err(), Error::NoJwsAlgorithm(algorithm));
    }
}

#[test]
fn what_needs_an_unprotected_header_is_not_compact() {
    let store = SignaturePolicyStore::new(
        DocSpecification::Oid(POLICY),
        PolicyDocument::Encoded(b"policy".to_vec()),
    );
    let options = Options::default()
        .signature_policy(policy())
        .signature_policy_store(store.clone());
    assert_eq!(
        sign(Payload::Attached(b"a"), Serialization::Compact, &options).unwrap_err(),
        Error::CompactUnprotectedHeader
    );
    let without_policy = Options::default().signature_policy_store(store);
    assert_eq!(
        sign(
            Payload::Attached(b"a"),
            Serialization::Flattened,
            &without_policy
        )
        .unwrap_err(),
        Error::UnknownPolicyHash
    );
    let other = SignaturePolicyStore::new(
        DocSpecification::Oid(POLICY),
        PolicyDocument::Encoded(b"other".to_vec()),
    );
    let options = Options::default()
        .signature_policy(policy())
        .signature_policy_store(other);
    assert_eq!(
        sign(Payload::Attached(b"a"), Serialization::Flattened, &options).unwrap_err(),
        Error::PolicyDocumentMismatch
    );
}

#[test]
fn an_unencoded_payload_that_cannot_be_written_is_refused() {
    let unencoded = Options::default().unencoded_payload(true);
    assert!(matches!(
        sign(
            Payload::Attached(b"a.b"),
            Serialization::Compact,
            &unencoded
        ),
        Err(Error::UnencodedPayload(_))
    ));
    assert!(matches!(
        sign(
            Payload::Attached(b"\xff"),
            Serialization::General,
            &unencoded
        ),
        Err(Error::UnencodedPayload(_))
    ));
    let bytes = signed(
        Payload::Attached(b"a\"b"),
        Serialization::General,
        &unencoded,
    );
    assert_eq!(Jws::open(&bytes).unwrap().payload(), Some(&b"a\"b"[..]));
}

#[test]
fn a_payload_the_options_do_not_fit_is_refused() {
    let typed = Options::default().content_type("text/plain");
    assert_eq!(
        sign(Payload::Detached(b"a"), Serialization::Compact, &typed).unwrap_err(),
        Error::ContentTypeOnDetached
    );
    let mixed = [
        Reference::by_uri("a", b"a".to_vec()),
        Reference::by_uri_hash("b", b"b".to_vec()),
    ];
    assert_eq!(
        sign(
            Payload::References(&mixed),
            Serialization::Compact,
            &Options::default()
        )
        .unwrap_err(),
        Error::MixedSigDMechanisms
    );
    let partial = [
        Reference::by_uri("a", b"a".to_vec()).content_type("text/plain"),
        Reference::by_uri("b", b"b".to_vec()),
    ];
    assert_eq!(
        sign(
            Payload::References(&partial),
            Serialization::Compact,
            &Options::default()
        )
        .unwrap_err(),
        Error::PartialContentTypes
    );
    assert_eq!(
        sign(
            Payload::References(&[]),
            Serialization::Compact,
            &Options::default()
        )
        .unwrap_err(),
        Error::NoSignedObjects
    );
}

#[test]
fn what_jades_cannot_write_of_the_shared_types_is_refused() {
    let sha1 = ExplicitPolicy::new(POLICY, PolicyHashAlgorithm::Sha1, vec![0x11; 20]);
    assert_eq!(
        sign(
            Payload::Attached(b"a"),
            Serialization::Compact,
            &Options::default().signature_policy(sha1)
        )
        .unwrap_err(),
        Error::JadesPolicyHash(PolicyHashAlgorithm::Sha1)
    );
    let qualified = CommitmentTypeIndication::new(CommitmentType::ProofOfOrigin)
        .qualifier(CommitmentQualifier::new(POLICY));
    assert_eq!(
        sign(
            Payload::Attached(b"a"),
            Serialization::Compact,
            &Options::default().commitment_type(qualified)
        )
        .unwrap_err(),
        Error::CommitmentQualifierInJades
    );
    let lines = SignerLocation::new().postal_address(["1", "2", "3", "4"]);
    assert_eq!(
        sign(
            Payload::Attached(b"a"),
            Serialization::Compact,
            &Options::default().signer_location(lines)
        )
        .unwrap_err(),
        Error::JadesPostalAddressLines { actual: 4 }
    );
}

#[test]
fn a_content_time_stamp_over_other_data_is_refused() {
    let token = common::time_stamp_request("content")
        .check(&common::read("tsa/content.tsr"))
        .unwrap();
    let options = Options::default().content_time_stamp(token);
    assert_eq!(
        sign(Payload::Attached(b"a"), Serialization::Compact, &options).unwrap_err(),
        Error::ContentTimeStampMismatch
    );
}

#[test]
fn phase_2_checks_the_values() {
    let pending = sign(
        Payload::Attached(b"a"),
        Serialization::Compact,
        &Options::default(),
    )
    .unwrap();
    assert_eq!(
        pending.clone().complete(&[]).unwrap_err(),
        Error::SignatureValueCount {
            expected: 1,
            actual: 0
        }
    );
    assert!(matches!(
        pending.complete(&[SignatureValue::new(vec![1; 3])]),
        Err(Error::SignatureValueLength { actual: 3, .. })
    ));
}

#[test]
fn co_signing_checks_the_detached_content() {
    let data = [Reference::by_uri_hash("a.txt", b"a".to_vec())];
    let bytes = signed(
        Payload::References(&data),
        Serialization::Flattened,
        &Options::default(),
    );
    let jws = Jws::open(&bytes).unwrap();
    let rsa = common::certificate("signer-rsa");
    let co_sign = |detached: &[&[u8]], options: &Options| {
        jws.co_sign(detached, &rsa, RS256, time(), options)
            .map(|_| ())
    };
    assert_eq!(
        co_sign(&[], &Options::default()),
        Err(Error::MissingContent)
    );
    assert_eq!(
        co_sign(&[b"a", b"b"], &Options::default()),
        Err(Error::DetachedContentCount {
            expected: 1,
            actual: 2
        })
    );
    assert_eq!(
        co_sign(&[b"b"], &Options::default()),
        Err(Error::DetachedContentMismatch)
    );
    assert_eq!(
        co_sign(&[b"a"], &Options::default().unencoded_payload(true)),
        Err(Error::B64Mismatch)
    );
    assert_eq!(co_sign(&[b"a"], &Options::default()), Ok(()));
}

#[test]
fn a_co_signature_keeps_every_byte_of_a_flattened_jws() {
    let header = protected("");
    let original = format!(
        "{{ \"x-member\" : [1, 2],\n  {} }}",
        entry(&header, Some(r#"{ "kid" : "k" }"#))
    )
    .replace("\"protected\"", "\"payload\": \"YQ\", \"protected\"");
    let jws = Jws::open(original.as_bytes()).unwrap();
    let pending = jws
        .co_sign(
            &[],
            &common::certificate("signer-rsa"),
            RS256,
            time(),
            &Options::default(),
        )
        .unwrap();
    let bytes = complete(pending);
    let text = String::from_utf8(bytes.clone()).unwrap();
    for kept in ["\"x-member\":[1, 2]", r#""header":{ "kid" : "k" }"#] {
        assert!(text.contains(kept), "{kept} in {text}");
    }
    let general = Jws::open(&bytes).unwrap();
    assert_eq!(general.serialization(), Serialization::General);
    assert_eq!(
        general.signatures()[0].encoded_protected_header(),
        jws.signatures()[0].encoded_protected_header()
    );
    assert_eq!(general.signatures().len(), 2);
}

#[test]
fn a_signature_time_stamp_only_inserts() {
    let bytes = common::read("jades/flattened-ps384-t.json");
    let base = common::read("jades/flattened-ps384.json");
    let inserted = bytes.len() - base.len();
    let start = bytes.iter().zip(&base).position(|(a, b)| a != b).unwrap();
    assert_eq!(&bytes[..start], &base[..start]);
    assert_eq!(&bytes[start + inserted..], &base[start..]);
}

#[test]
fn a_signature_with_defects_is_not_changed() {
    let header =
        protected(r#","sigD":{"mId":"http://uri.etsi.org/19182/ObjectIdByURI","pars":["a"]}"#);
    let jws = Jws::open(&flattened(&header, None, b"c")).unwrap();
    let defect = Error::JwsDefect(Defect::NotCritical("sigD".to_owned()));
    let rsa = common::certificate("signer-rsa");
    let first = SignerPath::signer(0);
    assert_eq!(
        jws.co_sign(&[], &rsa, RS256, time(), &Options::default())
            .unwrap_err(),
        defect
    );
    assert_eq!(
        jws.countersign(
            std::slice::from_ref(&first),
            &rsa,
            RS256,
            time(),
            &Options::default()
        )
        .unwrap_err(),
        defect
    );
    let request = jws.signature_time_stamp_request(
        &first,
        DigestAlgorithm::Sha256,
        None,
        &mut common::FixedRng(1),
    );
    assert_eq!(request.unwrap_err(), defect);
}

#[test]
fn countersignature_targets_are_checked() {
    let jws = Jws::open(&common::read("jades/flattened-ps384.json")).unwrap();
    let rsa = common::certificate("signer-rsa");
    let countersign = |targets: &[SignerPath]| {
        jws.countersign(targets, &rsa, RS256, time(), &Options::default())
            .map(|_| ())
    };
    assert_eq!(countersign(&[]), Err(Error::NoCountersignatureTarget));
    let first = SignerPath::signer(0);
    assert_eq!(
        countersign(&[first.clone(), first]),
        Err(Error::RepeatedCountersignatureTarget)
    );
    assert_eq!(
        countersign(&[SignerPath::signer(1)]),
        Err(Error::SignerNotFound {
            signer: 1,
            signers: 1
        })
    );
}

#[test]
fn a_time_stamp_over_other_data_is_refused() {
    let jws = Jws::open(&common::read("jades/flattened-ps384.json")).unwrap();
    let token = common::time_stamp_request("content")
        .check(&common::read("tsa/content.tsr"))
        .unwrap();
    assert_eq!(
        jws.add_signature_time_stamp(&SignerPath::signer(0), &token)
            .unwrap_err(),
        Error::TimeStamp(TimeStampError::ImprintMismatch)
    );
}

#[test]
fn only_jades_signs_with_ed25519() {
    let ed25519 = common::certificate("signer-ed25519");
    let algorithm = SignatureAlgorithm::Ed25519;
    let pending = jades::sign(
        Payload::Attached(b"a"),
        Serialization::Compact,
        &ed25519,
        algorithm,
        time(),
        &Options::default(),
    )
    .unwrap();
    let data = &pending.data_to_sign()[0];
    assert_eq!(data.digest(), Err(Error::AlgorithmWithoutDigest(algorithm)));
    let value = common::sign_ed25519("signer-ed25519", data);
    let jws = Jws::open(&pending.complete(&[value]).unwrap()).unwrap();
    assert_eq!(jws.signatures()[0].alg(), Some("EdDSA"));
    assert_eq!(jws.signatures()[0].algorithm(), Some(algorithm));
    let cades = rades::cades::sign(
        rades::cades::Content::Attached(b"a"),
        &ed25519,
        algorithm,
        time(),
        &rades::cades::Options::default(),
    );
    assert_eq!(cades.unwrap_err(), Error::AlgorithmWithoutDigest(algorithm));
    let xades = rades::xades::sign_enveloping(
        b"a",
        "text/plain",
        &ed25519,
        algorithm,
        time(),
        &rades::xades::Options::default(),
    );
    assert!(xades.is_err());
    let rsa = jades::sign(
        Payload::Attached(b"a"),
        Serialization::Compact,
        &common::certificate("signer-rsa"),
        algorithm,
        time(),
        &Options::default(),
    );
    assert!(matches!(rsa, Err(Error::AlgorithmMismatch { .. })));
}
