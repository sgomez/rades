//! The ASiC-E with XAdES cases of `tests/asic/cases.tsv` (`ASiC-E/XBB`, `ASiC-E/XBT`), signed
//! by rades; `oracles/dss` validates and compares them.

use crate::common;

use common::FixedRng;
use common::zip::{Item, Zip};
use der::asn1::ObjectIdentifier;
use rades::asic::{Container, DataObject, Target};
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
const SIGNATURES: &str = "META-INF/signatures1.xml";
const MANIFEST: &str = "META-INF/manifest.xml";
const DIFFICULT: &str = "ñandú 100%.txt";
const NESTED: &str = "docs/sub folder/hello.txt";

/// The one data object `tests/tsa/content.tsr` time-stamps.
fn one() -> Vec<DataObject> {
    vec![DataObject::new(
        "content.txt",
        "text/plain",
        common::read("cades/content.txt"),
    )]
}

/// Two data objects with a space, `%`, non-ASCII characters and subfolders in their names.
fn two() -> Vec<DataObject> {
    vec![
        DataObject::new(DIFFICULT, "text/plain", common::read("cades/content.txt")),
        DataObject::new(
            NESTED,
            "application/octet-stream",
            common::read("dss/hello.txt"),
        ),
    ]
}

fn value(signer: &str, algorithm: SignatureAlgorithm, data: &DataToSign) -> SignatureValue {
    match algorithm {
        SignatureAlgorithm::RsaPkcs1v15(_) => common::sign_rsa_pkcs1(signer, data),
        SignatureAlgorithm::RsaPss(_) => common::sign_rsa_pss(signer, data),
        _ => common::sign_ecdsa(signer, data),
    }
}

/// A new ASiC-E of `objects`, every one signed; with a content time stamp by
/// `tests/tsa/<content_time_stamp>.tsr` if named.
fn container(
    objects: Vec<DataObject>,
    signer: &str,
    algorithm: SignatureAlgorithm,
    options: &Options,
    content_time_stamp: Option<&str>,
) -> Vec<u8> {
    let container = Container::new_e(objects).unwrap();
    let names: Vec<String> = container
        .data_objects()
        .iter()
        .map(|o| o.name().to_owned())
        .collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let mut pending = container
        .sign_xades(
            &names,
            &common::certificate(signer),
            algorithm,
            SigningTime::from_unix_seconds(SIGNING_TIME).unwrap(),
            options,
        )
        .unwrap();
    if let Some(name) = content_time_stamp {
        let request = pending
            .content_time_stamp_request(DigestAlgorithm::Sha256, None, &mut FixedRng(0x91))
            .unwrap();
        pending = pending
            .content_time_stamp(&common::tsa::token(name, &request))
            .unwrap();
    }
    let value = value(signer, algorithm, &pending.data_to_sign()[0]);
    pending.complete(&[value]).unwrap().0
}

fn check(case: &str, bytes: &[u8]) {
    assert_eq!(Container::open(bytes).unwrap().deviations(), []);
    common::assert_golden(&format!("asic/{case}.asice"), bytes);
}

fn all_properties() -> Options {
    let policy = ExplicitPolicy::new(
        POLICY_OID,
        PolicyHashAlgorithm::Digest(DigestAlgorithm::Sha256),
        vec![0x5a; 32],
    );
    Options::default()
        .commitment_type(CommitmentTypeIndication::new(CommitmentType::ProofOfOrigin))
        .signer_attributes(SignerAttributesV2::claimed_roles(["supplier"]))
        .production_place(SignerLocation::new().locality("Madrid").country("ES"))
        .signature_policy(policy)
}

#[test]
fn one_and_two_data_objects_match_their_golden_vectors() {
    let options = Options::default();
    check(
        "e-xades-one",
        &container(one(), "signer-rsa", RSA_SHA256, &options, None),
    );
    check(
        "e-xades-two",
        &container(two(), "signer-rsa", RSA_SHA256, &options, None),
    );
}

#[test]
fn every_algorithm_matches_its_golden_vector() {
    use DigestAlgorithm::{Sha256, Sha384, Sha512};
    use SignatureAlgorithm::{Ecdsa, RsaPss};
    for (case, signer, algorithm) in [
        ("e-xades-rsa-pss-sha512", "signer-rsa", RsaPss(Sha512)),
        ("e-xades-ecdsa-sha256", "signer-ecdsa", Ecdsa(Sha256)),
        (
            "e-xades-ecdsa-p384-sha384",
            "signer-ecdsa-p384",
            Ecdsa(Sha384),
        ),
    ] {
        let bytes = container(two(), signer, algorithm, &Options::default(), None);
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
            "e-xades-commitment",
            Options::default()
                .commitment_type(CommitmentTypeIndication::new(CommitmentType::ProofOfOrigin)),
        ),
        (
            "e-xades-role",
            Options::default().signer_attributes(SignerAttributesV2::claimed_roles(["supplier"])),
        ),
        (
            "e-xades-place",
            Options::default()
                .production_place(SignerLocation::new().locality("Madrid").country("ES")),
        ),
        (
            "e-xades-policy",
            Options::default().signature_policy(policy),
        ),
    ] {
        let bytes = container(two(), "signer-rsa", RSA_SHA256, &options, None);
        check(case, &bytes);
    }
}

#[test]
fn a_content_time_stamp_matches_its_golden_vector() {
    let bytes = container(
        one(),
        "signer-rsa",
        RSA_SHA256,
        &Options::default(),
        Some("content"),
    );
    check("e-xades-content-time-stamp", &bytes);
}

/// `ASiC-E/XBB/13` with a claimed role: every signed property rades writes, over two objects.
#[test]
fn every_property_at_once_matches_its_golden_vector() {
    let bytes = container(
        two(),
        "signer-rsa",
        RSA_SHA256,
        &all_properties(),
        Some("bt-asic-e-ct-all"),
    );
    check("e-xades-all", &bytes);
}

/// `container` with its one signature stamped by `tests/tsa/<token>.tsr`.
fn augment(container: &[u8], token: &str) -> Vec<u8> {
    let container = Container::open(container).unwrap();
    let file = container.signature_files()[0];
    let id = file.xades().unwrap().signatures()[0]
        .id()
        .unwrap()
        .to_owned();
    let target = Target::Xades(id);
    let request = container
        .signature_time_stamp_request(
            file.name(),
            &target,
            DigestAlgorithm::Sha256,
            None,
            &mut FixedRng(0x91),
        )
        .unwrap();
    let token = common::tsa::token(token, &request);
    container
        .add_signature_time_stamp(file.name(), &target, &token)
        .unwrap()
}

#[test]
fn b_b_containers_reach_b_t() {
    for (name, from, token) in [
        ("e-xades-bt", "e-xades-two", "bt-asic-e-xades-two"),
        ("e-xades-all-bt", "e-xades-all", "bt-asic-e-xades-all"),
    ] {
        let bytes = augment(&common::read(&format!("asic/{from}.asice")), token);
        check(name, &bytes);
    }
}

/// The container of `e-xades-two` rebuilt with one part changed, which DSS must fail.
///
/// DSS judges neither `mimetype` nor the unsigned `manifest.xml` of an ASiC-E, but for the
/// manifest's absence: any value of the one, or any change to the other, passes.
#[test]
fn tampered_copies_match_their_golden_vectors() {
    let bytes = container(two(), "signer-rsa", RSA_SHA256, &Options::default(), None);
    let container = Container::open(&bytes).unwrap();
    let objects = container.data_objects();
    let first = objects[0].content().to_vec();
    let second = objects[1].content().to_vec();
    let signature = container.signature_files()[0].bytes().to_vec();
    let manifest = manifest_of(&bytes);
    let rebuild = |first: &[u8], manifest: Option<&[u8]>, signature: &[u8]| {
        let mut items = vec![
            Item::stored("mimetype", b"application/vnd.etsi.asic-e+zip"),
            Item::deflated(DIFFICULT, first),
            Item::deflated(NESTED, &second),
        ];
        items.extend(manifest.map(|m| Item::deflated(MANIFEST, m)));
        items.push(Item::deflated(SIGNATURES, signature));
        Zip::new(items).bytes()
    };
    let mut other_first = first.clone();
    other_first[0] ^= 1;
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
            "e-xades-tampered-manifest",
            rebuild(&first, None, &signature),
        ),
        (
            "e-xades-tampered-data-object",
            rebuild(&other_first, Some(&manifest), &signature),
        ),
        (
            "e-xades-tampered-signature",
            rebuild(&first, Some(&manifest), &other_signature),
        ),
    ] {
        common::assert_golden(&format!("asic/{case}.asice"), &tampered);
    }
}

/// The bytes of `manifest.xml` in a container rades wrote.
fn manifest_of(container: &[u8]) -> Vec<u8> {
    let record = common::zip::records(container)
        .into_iter()
        .find(|r| r.name == MANIFEST.as_bytes())
        .unwrap();
    let local = &record.local;
    let le16 = |at: usize| usize::from(u16::from_le_bytes([local[at], local[at + 1]]));
    let size = u32::from_le_bytes(local[18..22].try_into().unwrap()) as usize;
    let at = 30 + le16(26) + le16(28);
    miniz_oxide::inflate::decompress_to_vec(&local[at..at + size]).unwrap()
}
