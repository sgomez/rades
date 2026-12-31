//! The CAdES cases of TS 119 124-3 that `ASiC-E/ACAdES/2` of TS 119 164-3 repeats and no other
//! test has, each over an `ASiCManifest`.

use crate::asic_validate_e_cades::{HELLO, MANIFEST, SIGNATURE, findings, manifest, validate};
use crate::cades_validate::{NOW, oid};
use crate::common;

use common::cms::{attribute, children, resigned, signer_infos, with_signer_infos, with_unsigned};
use common::token::Token;
use rades::cades::{self, ContentHints, Content, Options};
use rades::validation::{ContainerReport, FileReport, FindingKind, TimeStampReport};
use rades::{
    CommitmentType, CommitmentTypeIndication, DigestAlgorithm, DisplayText, ExplicitPolicy,
    ObjectIdentifier, PolicyQualifier, SignatureAlgorithm, SignerAttributesV2, SignerLocation,
    SigningTime, UserNotice,
};

const CONTENT_TIME_STAMP: &str = "1.2.840.113549.1.9.16.2.20";
const SIGNATURE_TIME_STAMP: &str = "1.2.840.113549.1.9.16.2.14";
/// 2020-06-01T00:00:00Z, within the validity of `signer-expired`.
const IN_2020: u64 = 1_590_969_600;

fn sign(signer: &str, time: u64, content: &[u8], options: &Options) -> Vec<u8> {
    let pending = cades::sign(
        Content::Detached(content),
        &common::certificate(signer),
        SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256),
        SigningTime::from_unix_seconds(time).unwrap(),
        options,
    )
    .unwrap();
    let value = common::sign_rsa_pkcs1(signer, &pending.data_to_sign()[0]);
    pending.complete(&[value]).unwrap()
}

/// The report of the signature `signed` makes over the manifest of one data object.
fn report(signed: impl FnOnce(&[u8]) -> Vec<u8>) -> ContainerReport {
    let manifest = manifest(SIGNATURE, &[HELLO]);
    let signature = signed(&manifest);
    validate(&[HELLO, (MANIFEST, &manifest), (SIGNATURE, &signature)])
}

fn of_options(options: &Options) -> ContainerReport {
    report(|manifest| sign("signer-rsa", NOW.as_secs(), manifest, options))
}

/// The findings of each time stamp of the only signer, content ones first.
fn stamps(report: &ContainerReport) -> Vec<Vec<FindingKind>> {
    let FileReport::Cades(report) = report.files()[0].report() else {
        panic!("{report:?}")
    };
    let signer = &report.signatures()[0];
    let stamps = signer.content_time_stamps().iter();
    let kinds = |s: &TimeStampReport| s.findings().iter().map(|f| f.kind().clone()).collect();
    stamps.chain(signer.signature_time_stamps()).map(kinds).collect()
}

fn location() -> SignerLocation {
    SignerLocation::new().country("LU").locality("Kehlen")
}

fn commitment() -> CommitmentTypeIndication {
    CommitmentTypeIndication::new(CommitmentType::ProofOfApproval)
}

#[test]
fn a_certified_attribute_gives_no_finding() {
    // `CAdES/BES/3`: a claimed role rewritten as a certified attribute of the same length.
    let claimed = b"\x30\x17\xa0\x15\x30\x13\x30\x11\x06\x03\x55\x04\x48\x31\x0a\x0c\x08supplier";
    // The same `SignerAttributeV2`, with a certified attribute [1] and signed assertions [2].
    let certified = b"\x30\x17\xa1\x0b\x30\x09\x04\x07abcdefg\xa2\x08\x30\x06\x04\x04wxyz";
    let roles = SignerAttributesV2::claimed_roles(["supplier"]);
    let options = Options::default().signer_attributes(roles);
    let report = report(|manifest| {
        let signature = sign("signer-rsa", NOW.as_secs(), manifest, &options);
        resigned(&signature, |attributes| {
            for attribute in attributes {
                if attribute.windows(claimed.len()).any(|w| w == claimed) {
                    *attribute = common::replace(attribute, claimed, certified);
                }
            }
        })
    });
    assert_eq!(findings(&report.files()[0]), [[]]);
}

#[test]
fn every_attribute_of_the_simplest_form_at_once_gives_no_finding() {
    // `CAdES/BES/7`
    let data = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.1");
    let options = Options::default()
        .signer_location(location())
        .signer_attributes(SignerAttributesV2::claimed_roles(["supplier"]))
        .content_hints(ContentHints::new(Some("hello".to_owned()), data))
        .content_identifier(b"identifier".to_vec())
        .commitment_type(commitment());
    let report = report(|manifest| {
        let signature = sign("signer-rsa", NOW.as_secs(), manifest, &options);
        let token = Token::over(manifest, NOW.as_secs()).sign();
        resigned(&signature, |attributes| {
            attributes.push(attribute(&oid(CONTENT_TIME_STAMP), &token));
        })
    });
    assert_eq!(findings(&report.files()[0]), [[]]);
    assert_eq!(stamps(&report), [[FindingKind::NoCertificateChainFound]]);
}

#[test]
fn a_policy_with_a_user_notice_gives_no_finding() {
    // `CAdES/EPES/2`
    let notice = PolicyQualifier::UserNotice(UserNotice {
        notice_ref: None,
        explicit_text: Some(DisplayText::Utf8("notice".to_owned())),
    });
    let policy = ExplicitPolicy::age_v1_9().qualifier(notice);
    let report = of_options(&Options::default().signature_policy(policy));
    assert_eq!(findings(&report.files()[0]), [[]]);
}

#[test]
fn a_policy_with_a_location_and_a_commitment_gives_no_finding() {
    // `CAdES/EPES/3`
    let options = Options::default()
        .signature_policy(ExplicitPolicy::age_v1_9())
        .signer_location(location())
        .commitment_type(commitment());
    assert_eq!(findings(&of_options(&options).files()[0]), [[]]);
}

#[test]
fn a_certificate_expired_at_its_signature_time_stamp_is_out_of_bounds() {
    // `CAdES/TN/1`
    let report = report(|manifest| {
        let signature = sign("signer-expired", IN_2020, manifest, &Options::default());
        let info = &signer_infos(&signature)[0];
        let value = &children(info)[5];
        let token = Token::over(common::split(value).1, NOW.as_secs()).sign();
        let stamp = attribute(&oid(SIGNATURE_TIME_STAMP), &token);
        with_signer_infos(&signature, &[with_unsigned(info, &stamp)])
    });
    assert_eq!(findings(&report.files()[0]), [[FindingKind::OutsideCertificateValidity]]);
    assert_eq!(stamps(&report), [[FindingKind::NoCertificateChainFound]]);
}
