//! What `decode` tolerates in a CMS it did not make, and reports as a defect.

use crate::common;

use std::time::Duration;

use common::cms::{attribute, children, resigned, tlv, with_signer_infos, with_unsigned};
use der::Encode;
use rades::cades::{self, Certificates, Content, Defect, Options, Signer};
use rades::validation::{Context, FindingKind};
use rades::{
    DigestAlgorithm, ExplicitPolicy, ObjectIdentifier, SignatureAlgorithm, SignerLocation,
    SigningTime,
};

const RSA_SHA256: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);
/// 2026-10-21T12:00:00Z, within the test signers' validity.
const SIGNING_TIME: u64 = 1_792_584_000;

const SIGNING_TIME_ATTRIBUTE: &str = "1.2.840.113549.1.9.5";
const MESSAGE_DIGEST: &str = "1.2.840.113549.1.9.4";
const SIGNING_CERTIFICATE: &str = "1.2.840.113549.1.9.16.2.12";
const SIGNING_CERTIFICATE_V2: &str = "1.2.840.113549.1.9.16.2.47";
const SIGNATURE_POLICY: &str = "1.2.840.113549.1.9.16.2.15";
const COMMITMENT_TYPE: &str = "1.2.840.113549.1.9.16.2.16";
const SIGNER_LOCATION: &str = "1.2.840.113549.1.9.16.2.17";
const SIGNER_ATTRIBUTES_V2: &str = "0.4.0.19122.1.1";
const POLICY_STORE: &str = "0.4.0.19122.1.3";

fn sign(options: &Options) -> Vec<u8> {
    let pending = cades::sign(
        Content::Attached(b"hello"),
        &common::certificate("signer-rsa"),
        RSA_SHA256,
        SigningTime::from_unix_seconds(SIGNING_TIME).unwrap(),
        &options.clone().certificates(Certificates::Signer),
    )
    .unwrap();
    let value = common::sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
    pending.complete(&[value]).unwrap()
}

fn oid(text: &str) -> ObjectIdentifier {
    ObjectIdentifier::new_unwrap(text)
}

fn oid_der(text: &str) -> Vec<u8> {
    oid(text).to_der().unwrap()
}

fn malformed(text: &str) -> Defect {
    Defect::MalformedAttribute { oid: oid(text) }
}

/// The signature with the signed attribute of type `kind` edited, and signed again.
fn with_attribute(signature: &[u8], kind: &str, edit: impl FnOnce(&[u8]) -> Vec<u8>) -> Vec<u8> {
    let kind = oid_der(kind);
    resigned(signature, |attributes| {
        let found = attributes.iter_mut().find(|a| children(a)[0] == kind);
        let found = found.unwrap();
        let value = children(&children(found)[1]).concat();
        *found = attribute(&kind, &edit(&value));
    })
}

/// The only signer of a signature that reads with these defects and, validated, only lacks its
/// chain.
fn read_with(signature: &[u8], defects: &[Defect]) -> Signer {
    let decoded = cades::decode(signature).unwrap();
    assert_eq!(decoded.defects(), defects);
    let now = Duration::from_secs(SIGNING_TIME);
    let report = decoded.validate(&Context::new(now));
    let findings: Vec<_> = report.signatures()[0]
        .findings()
        .iter()
        .map(|finding| finding.kind().clone())
        .collect();
    assert_eq!(findings, [FindingKind::NoCertificateChainFound]);
    decoded.signers()[0].clone()
}

#[test]
fn a_signature_rades_makes_has_no_defect() {
    let signature = sign(&Options::default().signature_policy(ExplicitPolicy::age_v1_9()));
    let signer = read_with(&signature, &[]);
    assert!(signer.signature_policy().is_some());
}

#[test]
fn a_policy_hash_algorithm_that_is_no_digest_is_a_defect() {
    let signature = sign(&Options::default().signature_policy(ExplicitPolicy::age_v1_9()));
    let signature = with_attribute(&signature, SIGNATURE_POLICY, |value| {
        common::replace(value, &oid_der("1.3.14.3.2.26"), &oid_der("1.2.3.4.5.6"))
    });
    let signer = read_with(&signature, &[malformed(SIGNATURE_POLICY)]);
    assert_eq!(signer.signature_policy(), None);
    assert!(signer.signed_attribute(oid(SIGNATURE_POLICY)).is_some());
    common::assert_golden("cades/bb-attached-rsa-sha256-policy-hash.p7m", &signature);
}

#[test]
fn policy_qualifiers_without_their_sequence_of_are_a_defect() {
    let signature = sign(&Options::default().signature_policy(ExplicitPolicy::age_v1_9()));
    let signature = with_attribute(&signature, SIGNATURE_POLICY, |value| {
        let mut fields = children(value);
        fields[2] = children(&fields[2]).concat();
        tlv(0x30, &fields.concat())
    });
    let signer = read_with(&signature, &[malformed(SIGNATURE_POLICY)]);
    assert_eq!(signer.signature_policy(), None);
    common::assert_golden("cades/bb-attached-rsa-sha256-policy-qualifier.p7m", &signature);
}

#[test]
fn a_signer_location_address_of_the_wrong_type_is_a_defect() {
    let location = SignerLocation::new().postal_address(["1 Example Street"]);
    let signature = sign(&Options::default().signer_location(location));
    let signature = with_attribute(&signature, SIGNER_LOCATION, |value| {
        let mut value = value.to_vec();
        let at = value.windows(9).position(|w| w == b"1 Example").unwrap();
        value[at - 2] = 0x04;
        value
    });
    let signer = read_with(&signature, &[malformed(SIGNER_LOCATION)]);
    assert_eq!(signer.signer_location(), None);
    common::assert_golden("cades/bb-attached-rsa-sha256-location-type.p7m", &signature);
}

#[test]
fn any_byte_after_a_cms_file_is_a_defect() {
    let signature = sign(&Options::default());
    for trailing in [&[0][..], b"\n", b"trailing bytes"] {
        let file = [signature.as_slice(), trailing].concat();
        read_with(&file, &[Defect::TrailingBytes]);
    }
    let file = [signature.as_slice(), b"trailing bytes"].concat();
    common::assert_golden("cades/bb-attached-rsa-sha256-trailing-bytes.p7m", &file);
}

#[test]
fn every_attribute_rades_interprets_is_left_out_when_malformed() {
    let signature = sign(&Options::default());
    let null = tlv(0x05, b"");
    for kind in [
        SIGNING_TIME_ATTRIBUTE,
        SIGNATURE_POLICY,
        SIGNER_LOCATION,
        SIGNER_ATTRIBUTES_V2,
        COMMITMENT_TYPE,
        SIGNING_CERTIFICATE,
        SIGNING_CERTIFICATE_V2,
        MESSAGE_DIGEST,
    ] {
        let value = if kind == SIGNATURE_POLICY {
            tlv(0x02, &[1])
        } else {
            null.clone()
        };
        let changed = resigned(&signature, |attributes| {
            let kind = oid_der(kind);
            let mut replaced = vec![kind.clone()];
            if kind == oid_der(SIGNING_CERTIFICATE) {
                // The v1 reference is read only in the absence of the v2.
                replaced.push(oid_der(SIGNING_CERTIFICATE_V2));
            }
            attributes.retain(|a| !replaced.contains(&children(a)[0]));
            attributes.push(attribute(&kind, &value));
        });
        let decoded = cades::decode(&changed).unwrap();
        assert_eq!(decoded.defects(), [malformed(kind)], "{kind}");
    }

    let mut info = common::cms::signer_infos(&signature);
    info[0] = with_unsigned(&info[0], &attribute(&oid_der(POLICY_STORE), &null));
    let changed = with_signer_infos(&signature, &info);
    let signer = read_with(&changed, &[malformed(POLICY_STORE)]);
    assert_eq!(signer.signature_policy_store(), None);
}
