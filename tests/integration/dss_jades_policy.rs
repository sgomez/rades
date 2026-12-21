//! The signature policy cases of `tests/jades/cases-policy.tsv`, signed by rades and tampered;
//! `oracles/dss` validates and compares them.

use crate::common;

use rades::jades::{self, Options, Payload, Serialization};
use rades::{
    DigestAlgorithm, DocSpecification, ExplicitPolicy, PolicyDocument, PolicyHashAlgorithm,
    PolicyIdentifier, SignatureAlgorithm, SignaturePolicyStore, SigningTime,
};
use sha2::Digest as _;

const TIME: u64 = 1_792_584_000;
const OID: &str = "1.2.3.4.5.6";
const URI: &str = "https://example.test/policy";
const POLICY_HASH: &str = "c6iy4PILLeNPBG/8qC8Ca16eqvqqpNWq4m8Co9YSfEw=";

fn policy(identifier: PolicyIdentifier) -> ExplicitPolicy {
    let document = common::read("jades/policy.txt");
    ExplicitPolicy::new(
        identifier,
        PolicyHashAlgorithm::Digest(DigestAlgorithm::Sha256),
        sha2::Sha256::digest(document).to_vec(),
    )
}

fn hash() -> Vec<u8> {
    sha2::Sha256::digest(common::read("jades/policy.txt")).to_vec()
}

fn store() -> SignaturePolicyStore {
    SignaturePolicyStore::new(
        DocSpecification::Oid("1.2.3.4.5.7".parse().unwrap()),
        PolicyDocument::Encoded(common::read("jades/policy.txt")),
    )
}

fn sign(serialization: Serialization, options: &Options) -> Vec<u8> {
    let pending = jades::sign(
        Payload::Attached(&common::read("jades/hello.txt")),
        serialization,
        &common::certificate("signer-ecdsa"),
        SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256),
        SigningTime::from_unix_seconds(TIME).unwrap(),
        options,
    )
    .unwrap();
    let value = common::sign_ecdsa("signer-ecdsa", &pending.data_to_sign()[0]);
    pending.complete(&[value]).unwrap()
}

fn assert_listed(file: &str, line: &str) {
    let text = String::from_utf8(common::read(&format!("jades/{file}"))).unwrap();
    assert!(
        text.lines().any(|l| l == line),
        "tests/jades/{file} lacks the line {line:?}"
    );
}

fn case(name: &str, serialization: &str, options: &str) {
    assert_listed(
        "cases-policy.tsv",
        &format!(
            "{name}\t{serialization}\tB\tattached\ttrue\tecdsa\tSHA-256\t{TIME}\thello.txt:-:hello.txt\t{options}"
        ),
    );
}

fn extension(serialization: Serialization) -> &'static str {
    if serialization == Serialization::Compact {
        "jws"
    } else {
        "json"
    }
}

/// The cases: name, serialization, its `cases-policy.tsv` options and rades' options.
fn cases() -> Vec<(&'static str, Serialization, String, Options)> {
    let oid: PolicyIdentifier = OID.parse::<der::asn1::ObjectIdentifier>().unwrap().into();
    let by_oid = format!("policy=urn:oid:{OID},policy-hash={POLICY_HASH}");
    let store_options = format!("{by_oid},policy-store=policy.txt,policy-spec=urn:oid:1.2.3.4.5.7");
    let both = PolicyIdentifier::Both {
        oid: OID.parse().unwrap(),
        uri: URI.to_owned(),
    };
    vec![
        (
            "flattened-policy-oid",
            Serialization::Flattened,
            by_oid.clone(),
            Options::default().signature_policy(policy(oid.clone())),
        ),
        (
            "compact-policy-uri",
            Serialization::Compact,
            format!("policy={URI},policy-hash={POLICY_HASH}"),
            Options::default().signature_policy(policy(PolicyIdentifier::Uri(URI.to_owned()))),
        ),
        (
            "general-policy-both",
            Serialization::General,
            format!("{by_oid},policy-uri={URI}"),
            Options::default().signature_policy(policy(both)),
        ),
        (
            "flattened-policy-store",
            Serialization::Flattened,
            store_options.clone(),
            Options::default()
                .signature_policy(policy(oid.clone()))
                .signature_policy_store(store()),
        ),
        (
            "general-policy-store",
            Serialization::General,
            store_options,
            Options::default()
                .signature_policy(policy(oid))
                .signature_policy_store(store()),
        ),
    ]
}

#[test]
fn each_case_matches_its_golden_vector() {
    for (name, serialization, listed, options) in cases() {
        let extension = extension(serialization);
        let form = name.split('-').next().unwrap();
        common::assert_golden(
            &format!("jades/{name}.{extension}"),
            &sign(serialization, &options),
        );
        case(name, form, &listed);
        assert_listed(
            "manifest-policy.tsv",
            &format!("{name}.{extension}\tTOTAL_PASSED\tJAdES-BASELINE-B"),
        );
    }
}

/// `jws` with `from` replaced by `to` once, with the verdict DSS gives.
fn tampered(name: &str, what: &str, jws: &str, from: &str, to: &str, verdict: &str) {
    assert!(jws.contains(from), "{name}: {from} is not in the JWS");
    let file = format!("{name}-tampered-{what}.json");
    common::assert_golden(
        &format!("jades/{file}"),
        jws.replacen(from, to, 1).as_bytes(),
    );
    assert_listed(
        "manifest-policy.tsv",
        &format!("{file}\t{verdict}\tJAdES-BASELINE-B"),
    );
}

#[test]
fn tampered_copies_match_their_golden_vectors() {
    use base64ct::{Base64UrlUnpadded, Encoding as _};
    let (name, serialization, _, options) = cases().swap_remove(0);
    let jws = String::from_utf8(sign(serialization, &options)).unwrap();
    let protected = jws.split('"').nth(7).unwrap();
    let header = String::from_utf8(Base64UrlUnpadded::decode_vec(protected).unwrap()).unwrap();
    let digest = Base64UrlUnpadded::encode_string(&hash());
    let other = header.replacen(&digest, &"A".repeat(digest.len()), 1);
    tampered(
        name,
        "protected",
        &jws,
        protected,
        &Base64UrlUnpadded::encode_string(other.as_bytes()),
        "TOTAL_FAILED:HASH_FAILURE",
    );
    let (name, serialization, _, options) = cases().swap_remove(3);
    let jws = String::from_utf8(sign(serialization, &options)).unwrap();
    let component = jws
        .split("\"etsiU\":[\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap();
    let text = String::from_utf8(Base64UrlUnpadded::decode_vec(component).unwrap()).unwrap();
    let document = Base64UrlUnpadded::encode_string(&common::read("jades/policy.txt"));
    let other = text.replacen(
        &document,
        &Base64UrlUnpadded::encode_string(b"another policy\n"),
        1,
    );
    tampered(
        name,
        "etsiu",
        &jws,
        component,
        &Base64UrlUnpadded::encode_string(other.as_bytes()),
        // etsiU is unsigned: the signature holds, the store no longer matches `digVal`.
        "TOTAL_PASSED",
    );
}
