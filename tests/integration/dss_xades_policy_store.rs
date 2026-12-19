//! XAdES golden vectors with a `SignaturePolicyStore` added to a finished signature;
//! `oracles/dss` validates them and has DSS add the same store to the same signatures, and
//! `oracles/autofirma` verifies them.

use crate::common;

use common::FixedRng;
use common::tsa::token;
use rades::cades::SignerPath;
use rades::xades::{
    self, Canonicalization, CountersignatureForm, Document, EnvelopedForm, Options,
};
use rades::{
    DigestAlgorithm, DocSpecification, ExplicitPolicy, ObjectIdentifier, PolicyDocument,
    PolicyHashAlgorithm, SignatureAlgorithm, SignaturePolicyStore, SigningTime,
};
use sha2::Digest as _;

/// 2026-10-21T12:00:00Z, within the test signers' validity.
const SIGNING_TIME: u64 = 1_792_584_000;
const RSA_SHA256: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);
const ECDSA_SHA256: SignatureAlgorithm = SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256);
const POLICY_OID: &str = "1.2.3.4.5.6";
const LOCAL_URI: &str = "file:///policy.txt";

fn hello() -> Vec<u8> {
    common::read("xades/hello.txt")
}

fn time(seconds: u64) -> SigningTime {
    SigningTime::from_unix_seconds(SIGNING_TIME + seconds).unwrap()
}

fn options() -> Options {
    Options::default().signature_policy(ExplicitPolicy::new(
        POLICY_OID.parse::<ObjectIdentifier>().unwrap(),
        PolicyHashAlgorithm::Digest(DigestAlgorithm::Sha256),
        sha2::Sha256::digest(hello()).to_vec(),
    ))
}

fn store(document: PolicyDocument) -> SignaturePolicyStore {
    SignaturePolicyStore::new(DocSpecification::Oid(POLICY_OID.parse().unwrap()), document)
}

fn with_document() -> SignaturePolicyStore {
    store(PolicyDocument::Encoded(hello()))
}

fn with_local_uri() -> SignaturePolicyStore {
    store(PolicyDocument::LocalUri(LOCAL_URI.to_owned()))
}

fn add(name: &str, xml: &[u8], path: &SignerPath, store: &SignaturePolicyStore) -> Vec<u8> {
    let stored = Document::open(xml)
        .unwrap()
        .add_signature_policy_store(path, store)
        .unwrap();
    common::assert_golden(&format!("xades/{name}.xml"), &stored);
    stored
}

fn first() -> SignerPath {
    SignerPath::signer(0)
}

/// An enveloping signature of `hello.txt` under a policy whose hash is the one of `hello.txt`.
fn base() -> Vec<u8> {
    let pending = xades::sign_enveloping(
        &hello(),
        "text/plain",
        &common::certificate("signer-rsa"),
        RSA_SHA256,
        time(0),
        &options(),
    )
    .unwrap();
    let value = common::sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
    let signature = pending.complete(&[value]).unwrap();
    common::assert_golden("xades/policy-store-base.xml", &signature);
    signature
}

/// `XAdES/BB/16` and `/17`: the policy document and a local URI to it.
#[test]
fn each_form_matches_its_golden_vector() {
    let base = base();
    let stored = add("policy-store", &base, &first(), &with_document());
    add("policy-store-uri", &base, &first(), &with_local_uri());
    let tampered = common::replace(&stored, b"T12:00:00Z<", b"T13:00:00Z<");
    common::assert_golden("xades/policy-store-tampered.xml", &tampered);
    // The store is unsigned: a byte of the document changes and the signature still validates.
    let document = b"<xades141:SignaturePolicyDocument>SGVs";
    let altered = common::replace(&stored, document, b"<xades141:SignaturePolicyDocument>SGVt");
    common::assert_golden("xades/policy-store-altered.xml", &altered);
}

#[test]
fn a_co_signature_and_a_countersignature_match_their_golden_vectors() {
    let open = {
        let pending = Document::open(&common::read("xades/document.xml"))
            .unwrap()
            .sign_enveloped(
                EnvelopedForm::Open,
                "text/xml",
                &common::certificate("signer-rsa"),
                RSA_SHA256,
                time(0),
                &options(),
            )
            .unwrap();
        let value = common::sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
        pending.complete(&[value]).unwrap()
    };
    let pending = Document::open(&open)
        .unwrap()
        .co_sign_enveloped(
            EnvelopedForm::Open,
            "text/xml",
            &common::certificate("signer-ecdsa"),
            ECDSA_SHA256,
            time(3600),
            &options(),
        )
        .unwrap();
    let value = common::sign_ecdsa("signer-ecdsa", &pending.data_to_sign()[0]);
    let both = pending.complete(&[value]).unwrap();
    add(
        "policy-store-cosign",
        &both,
        &SignerPath::signer(1),
        &with_document(),
    );
    let pending = Document::open(&open)
        .unwrap()
        .countersign(
            &[first()],
            CountersignatureForm::Enveloped,
            &common::certificate("signer-ecdsa"),
            ECDSA_SHA256,
            time(10_800),
            &options(),
        )
        .unwrap();
    let value = common::sign_ecdsa("signer-ecdsa", &pending.data_to_sign()[0]);
    let countersigned = pending.complete(&[value]).unwrap();
    add(
        "policy-store-countersign",
        &countersigned,
        &first().countersignature(0),
        &with_document(),
    );
}

/// The AGE 1.9 policy hash is SHA-1, which rades does not compute: the store goes unchecked.
#[test]
fn the_age_recipe_and_autofirmas_signature_match_their_golden_vectors() {
    let stamped = common::read("xades/bt-age.xml");
    add("policy-store-age-bt", &stamped, &first(), &with_document());
    let age = common::read("xades/age-enveloped-open.xml");
    let stored = add("policy-store-age", &age, &first(), &with_local_uri());
    let document = Document::open(&stored).unwrap();
    let request = document
        .signature_time_stamp_request(
            &first(),
            Canonicalization::Exclusive,
            DigestAlgorithm::Sha256,
            None,
            &mut FixedRng(0x91),
        )
        .unwrap();
    let stamped = document
        .add_signature_time_stamp(
            &first(),
            Canonicalization::Exclusive,
            &token("bt-xades-age", &request),
        )
        .unwrap();
    common::assert_golden("xades/policy-store-age-then-stamp.xml", &stamped);
    add(
        "policy-store-autofirma-age",
        &common::read("autofirma/xades-enveloped-rsa-age.xml"),
        &first(),
        &with_document(),
    );
}
