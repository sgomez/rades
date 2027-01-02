//! The texts of the signature dictionary and the optional attributes of a PAdES B-B.

use crate::common;

use common::pades::{RSA_SHA256, pending, sign};
use common::pdf::one_page;
use common::{assert_golden, certificate};
use rades::pades::{Document, Options, SignatureContent};
use rades::{
    CommitmentType, CommitmentTypeIndication, Error, ExplicitPolicy, PolicyHashAlgorithm,
    PolicyIdentifier, SignaturePolicy,
};

fn blank() -> Vec<u8> {
    one_page("", &[]).build()
}

fn texts() -> Options {
    Options::default()
        .reason("Approval")
        .location("Sevilla")
        .contact_info("sign@example.org")
        .name("Test Signer")
}

fn commitment() -> CommitmentTypeIndication {
    CommitmentTypeIndication::new(CommitmentType::ProofOfApproval)
}

/// Roles and a commitment type, which cannot go with a reason.
fn with_attributes(options: Options) -> Options {
    options
        .claimed_roles(["supplier", "auditor"])
        .commitment_type(commitment())
}

fn signature_of(pdf: &[u8]) -> rades::pades::FieldSignature {
    let document = Document::open(pdf).unwrap();
    document.signature_fields()[0].signature().unwrap().clone()
}

#[test]
fn the_texts_are_in_the_dictionary_and_read_back() {
    let signed = sign(&blank(), &texts());
    let text = String::from_utf8_lossy(&signed).into_owned();
    for entry in [
        "/Reason (Approval)",
        "/Location (Sevilla)",
        "/ContactInfo (sign@example.org)",
        "/Name (Test Signer)",
    ] {
        assert!(text.contains(entry), "{entry}");
    }
    let signature = signature_of(&signed);
    assert_eq!(signature.reason(), Some("Approval"));
    assert_eq!(signature.location(), Some("Sevilla"));
    assert_eq!(signature.contact_info(), Some("sign@example.org"));
    assert_eq!(signature.name(), Some("Test Signer"));
}

#[test]
fn each_text_works_alone() {
    let signed = sign(&blank(), &Options::default().location("Sevilla"));
    let signature = signature_of(&signed);
    assert_eq!(signature.location(), Some("Sevilla"));
    assert_eq!(signature.reason(), None);
    assert_eq!(signature.contact_info(), None);
    assert_eq!(signature.name(), None);
}

#[test]
fn texts_outside_pdf_doc_encoding_are_utf16_and_read_back() {
    let options = Options::default()
        .reason("Aprobación \u{4e2d}")
        .location("Sevilla (España) \\ ñ")
        .name("Ana \u{1f600}");
    let signed = sign(&blank(), &options);
    assert!(
        signed
            .windows(9)
            .any(|w| w == b"/Reason (" || w == b"/Reason <")
    );
    let signature = signature_of(&signed);
    assert_eq!(signature.reason(), Some("Aprobación \u{4e2d}"));
    assert_eq!(signature.location(), Some("Sevilla (España) \\ ñ"));
    assert_eq!(signature.name(), Some("Ana \u{1f600}"));
}

#[test]
fn claimed_roles_a_commitment_and_a_policy_read_back() {
    let options = Options::default()
        .claimed_roles(["supplier", "auditor"])
        .commitment_type(commitment());
    let signed = sign(&blank(), &options);
    let signature = signature_of(&signed);
    let SignatureContent::Cms(cms) = signature.content() else {
        panic!("{:?}", signature.content());
    };
    let first = &cms.signers()[0];
    assert_eq!(
        first.signer_attributes().unwrap().roles(),
        ["supplier", "auditor"]
    );
    assert_eq!(first.commitment_types(), [commitment()]);

    let signed = sign(
        &blank(),
        &Options::default().signature_policy(ExplicitPolicy::age_v1_9()),
    );
    let signature = signature_of(&signed);
    let SignatureContent::Cms(cms) = signature.content() else {
        panic!("{:?}", signature.content());
    };
    let Some(SignaturePolicy::Explicit(policy)) = cms.signers()[0].signature_policy() else {
        panic!("explicit policy expected");
    };
    assert_eq!(policy, &ExplicitPolicy::age_v1_9());
}

#[test]
fn every_option_combines_with_the_others() {
    let options = with_attributes(
        Options::default()
            .location("Sevilla")
            .contact_info("sign@example.org")
            .name("Test Signer")
            .new_field("Signed")
            .chain(["intermediate", "root"].map(certificate).to_vec()),
    );
    let signed = sign(&blank(), &options);
    let signature = signature_of(&signed);
    assert_eq!(signature.name(), Some("Test Signer"));
    assert!(matches!(signature.content(), SignatureContent::Cms(_)));
}

#[test]
fn a_reason_next_to_a_policy_or_a_commitment_is_refused_before_any_data_to_sign() {
    let policy = Options::default()
        .reason("Approval")
        .signature_policy(ExplicitPolicy::age_v1_9());
    let commitment = Options::default()
        .reason("Approval")
        .commitment_type(commitment());
    for options in [policy, commitment] {
        let error = pending(&blank(), "signer-rsa", RSA_SHA256, &options).unwrap_err();
        assert!(
            matches!(
                error,
                Error::Pdf(rades::pades::PdfError::ReasonWithPolicyOrCommitment)
            ),
            "{error:?}"
        );
    }
}

#[test]
fn a_policy_and_a_commitment_without_a_reason_are_in() {
    let options = Options::default()
        .signature_policy(ExplicitPolicy::age_v1_9())
        .commitment_type(commitment());
    pending(&blank(), "signer-rsa", RSA_SHA256, &options).unwrap();
}

#[test]
fn two_commitment_types_are_refused_before_any_data_to_sign() {
    let options = Options::default()
        .commitment_type(commitment())
        .commitment_type(commitment());
    let error = pending(&blank(), "signer-rsa", RSA_SHA256, &options).unwrap_err();
    assert!(
        matches!(error, Error::SeveralCommitmentTypes),
        "{error:?}"
    );
}

#[test]
fn every_option_matches_its_golden_vector() {
    for (name, options) in [
        ("texts", texts()),
        (
            "texts-utf16",
            Options::default().reason("Aprobación \u{4e2d}").name("Ana"),
        ),
        ("roles", Options::default().claimed_roles(["supplier"])),
        (
            "commitment",
            Options::default().commitment_type(commitment()),
        ),
        (
            "policy",
            Options::default().signature_policy(ExplicitPolicy::age_v1_9()),
        ),
        (
            "all",
            with_attributes(
                Options::default()
                    .location("Sevilla")
                    .contact_info("sign@example.org")
                    .name("Test Signer"),
            )
            .signature_policy(ExplicitPolicy::age_v1_9()),
        ),
    ] {
        assert_golden(
            &format!("pades/bb-options-{name}.pdf"),
            &sign(&blank(), &options),
        );
    }
}

#[test]
fn tampered_copies_match_their_golden_vectors() {
    let signed = sign(&blank(), &texts());
    for (name, from, to) in [
        ("reason", "/Reason (Approval)", "/Reason (Approvals)"),
        ("location", "/Location (Sevilla)", "/Location (Sevillb)"),
    ] {
        let tampered = common::pdf::replace(&signed, from, to);
        assert_golden(
            &format!("pades/bb-options-texts-tampered-{name}.pdf"),
            &tampered,
        );
    }
}

#[test]
fn a_policy_named_by_a_uri_alone_is_refused_before_any_data_to_sign() {
    let policy = ExplicitPolicy::new(
        PolicyIdentifier::Uri("https://example.org/policy.pdf".to_owned()),
        PolicyHashAlgorithm::Sha1,
        vec![0x5a; 20],
    );
    let options = Options::default().signature_policy(policy);
    let error = pending(&blank(), "signer-rsa", RSA_SHA256, &options).unwrap_err();
    assert_eq!(error, Error::PolicyWithoutOid);
}

#[test]
fn a_commitment_type_with_a_uri_alone_is_refused_before_any_data_to_sign() {
    let by_uri = CommitmentType::Other(rades::OtherCommitmentType::from_uri(
        "urn:example:commitment",
    ));
    let options = Options::default().commitment_type(CommitmentTypeIndication::new(by_uri));
    let error = pending(&blank(), "signer-rsa", RSA_SHA256, &options).unwrap_err();
    assert_eq!(error, Error::CommitmentTypeWithoutOid);
}
