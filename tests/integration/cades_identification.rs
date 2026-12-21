//! What `validate` finds of a CAdES signer's format and of the certificate it binds.

use crate::cades_validate::{
    NOW, SIGNATURE_VALUE, findings, kinds, oid, sign, unsupported, validate, with_field,
};
use crate::common;

use common::cms::{attribute, children, resigned, tlv};
use rades::cades::Content;
use rades::validation::{Context, FindingKind, FormatFault, Material, SubIndication};
use sha2::Digest;

const CONTENT_TYPE: &str = "1.2.840.113549.1.9.3";
const MESSAGE_DIGEST: &str = "1.2.840.113549.1.9.4";
const SIGNING_CERTIFICATE: &str = "1.2.840.113549.1.9.16.2.12";
const SIGNING_CERTIFICATE_V2: &str = "1.2.840.113549.1.9.16.2.47";

fn signature() -> Vec<u8> {
    sign(Content::Attached(&common::read("cades/content.txt")))
}

fn without(signature: &[u8], name: &str) -> Vec<u8> {
    let name = oid(name);
    resigned(signature, |attributes| {
        attributes.retain(|a| children(a)[0] != name);
    })
}

/// The signature with its `signing-certificate-v2` changed.
fn with_reference(signature: &[u8], change: impl Fn(&[u8]) -> Vec<u8>) -> Vec<u8> {
    let name = oid(SIGNING_CERTIFICATE_V2);
    resigned(signature, |attributes| {
        for a in attributes.iter_mut().filter(|a| children(a)[0] == name) {
            *a = change(a);
        }
    })
}

/// An `ESSCertID` or `ESSCertIDv2` of these fields, as the value of its attribute.
fn reference(name: &str, fields: &[Vec<u8>]) -> Vec<u8> {
    let certs = tlv(0x30, &tlv(0x30, &fields.concat()));
    attribute(&oid(name), &tlv(0x30, &certs))
}

fn sha1_reference() -> Vec<u8> {
    let hash = sha1::Sha1::digest(common::certificate_der("signer-rsa"));
    reference(SIGNING_CERTIFICATE, &[tlv(0x04, &hash)])
}

fn assert_reproduction(name: &str, signature: &[u8]) {
    common::assert_golden(&format!("cades/bb-attached-rsa-sha256-{name}.p7m"), signature);
}

#[test]
fn a_reference_to_another_certificate_leaves_the_signer_unidentified_but_verified() {
    let digest = sha2::Sha256::digest(common::certificate_der("signer-rsa"));
    let other = with_reference(&signature(), |a| common::replace(a, &digest, &[0; 32]));
    assert_eq!(findings(&other), [FindingKind::NoSigningCertificateFound]);
    assert_reproduction("other-certificate-digest", &other);

    let forged = with_field(&other, SIGNATURE_VALUE, tlv(0x04, &[1; 256]));
    assert_eq!(
        findings(&forged),
        [
            FindingKind::NoSigningCertificateFound,
            FindingKind::SigCryptoFailure
        ]
    );
}

#[test]
fn a_reference_is_matched_with_its_own_digest_algorithm() {
    let der = common::certificate_der("signer-rsa");
    let sha224 = [
        tlv(0x30, &oid("2.16.840.1.101.3.4.2.4")),
        tlv(0x04, &sha2::Sha224::digest(&der)),
    ];
    let sha224 = with_reference(&signature(), |_| {
        reference(SIGNING_CERTIFICATE_V2, &sha224)
    });
    assert_eq!(findings(&sha224), []);

    let v1 = with_reference(&signature(), |_| sha1_reference());
    assert!(matches!(
        findings(&v1)[..],
        [FindingKind::WeakAlgorithm {
            material: Material::SigningCertificateReference,
            ..
        }]
    ));
}

#[test]
fn a_reference_digest_rades_does_not_compute_is_unsupported() {
    let unknown = [tlv(0x30, &oid("1.2.3.4")), tlv(0x04, &[0; 32])];
    let signature = with_reference(&signature(), |_| {
        reference(SIGNING_CERTIFICATE_V2, &unknown)
    });
    let expected = unsupported(Material::SigningCertificateReference, "1.2.3.4");
    assert_eq!(findings(&signature), [expected]);
}

#[test]
fn a_mismatched_issuer_serial_is_only_a_warning() {
    let certificate = common::certificate("signer-rsa");
    let serial = certificate.serial_number();
    let mut other = serial.to_vec();
    *other.last_mut().unwrap() ^= 1;
    let signature = with_reference(&signature(), |a| common::replace(a, serial, &other));
    assert_eq!(findings(&signature), [FindingKind::IssuerSerialMismatch]);
    assert_eq!(FindingKind::IssuerSerialMismatch.sub_indication(), None);
    assert_reproduction("issuer-serial", &signature);
}

#[test]
fn a_signature_that_binds_no_certificate_is_reported() {
    let signature = without(&signature(), SIGNING_CERTIFICATE_V2);
    let missing = FindingKind::NoSigningCertificateReference;
    assert_eq!(findings(&signature), std::slice::from_ref(&missing));
    assert_eq!(missing.sub_indication(), None);
    assert_reproduction("no-signing-certificate", &signature);
}

#[test]
fn a_repeated_signing_certificate_reference_is_reported() {
    let signature = resigned(&signature(), |attributes| attributes.push(sha1_reference()));
    let several = FindingKind::SeveralSigningCertificateReferences;
    assert_eq!(findings(&signature), std::slice::from_ref(&several));
    assert_eq!(several.sub_indication(), None);
    assert_reproduction("two-signing-certificates", &signature);
}

#[test]
fn signed_attributes_without_a_message_digest_are_a_format_failure() {
    let signature = without(&signature(), MESSAGE_DIGEST);
    let failure = FindingKind::FormatFailure {
        fault: FormatFault::MissingMessageDigest,
    };
    assert_eq!(findings(&signature), std::slice::from_ref(&failure));
    assert_eq!(
        failure.sub_indication(),
        Some(SubIndication::FormatFailure)
    );
    assert_reproduction("no-message-digest", &signature);

    let forged = with_field(&signature, SIGNATURE_VALUE, tlv(0x04, &[1; 256]));
    assert_eq!(findings(&forged), [failure, FindingKind::SigCryptoFailure]);
}

#[test]
fn signed_attributes_without_a_content_type_are_a_format_failure() {
    let signature = without(&signature(), CONTENT_TYPE);
    let failure = FindingKind::FormatFailure {
        fault: FormatFault::MissingContentType,
    };
    assert_eq!(findings(&signature), [failure]);
    assert_reproduction("no-content-type", &signature);
}

#[test]
fn of_two_certificates_with_the_signers_key_identifier_the_referenced_one_is_identified() {
    let certificate = common::certificate("signer-rsa");
    let der = common::certificate_der("signer-rsa");
    let mut serial = certificate.serial_number().to_vec();
    *serial.last_mut().unwrap() ^= 1;
    let namesake = common::replace(&der, certificate.serial_number(), &serial);
    let signature = common::cms::with_key_identifier(&signature(), &der, &[namesake, der.clone()]);
    let report = validate(&signature, &Context::new(NOW));
    assert_eq!(kinds(&report), []);
    assert_eq!(report.summary().signing_certificate(), Some(&certificate));
}
