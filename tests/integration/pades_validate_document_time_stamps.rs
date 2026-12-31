//! What a later document time stamp of a PDF proves of the signatures before it.

use crate::common;

use std::time::Duration;

use common::crl::CrlBuilder;
use common::foreign::Foreign;
use common::pades::{RSA_SHA256, pending, sign};
use common::pdf::one_page;
use common::revocation::{rng, token_at};
use rades::cades::{self, SignerPath};
use rades::pades::{Document, Options, SignatureContent};
use rades::validation::{
    BestSignatureTime, Context, DocumentReport, FindingKind, JudgedAt, SignatureReport, ValidationMaterial,
};
use rades::{DigestAlgorithm, SignatureAlgorithm, SigningTime};

/// 2026-12-31T00:00:00Z.
const NOW: Duration = Duration::from_secs(1_798_675_200);
/// When the certificate of the signer was revoked, and the second before.
pub(crate) const REVOKED_AT: &str = "20261220000000Z";
pub(crate) const BEFORE: &str = "20261219235959Z";
const JUST_BEFORE: Duration = Duration::from_secs(1_797_724_799);
/// 2026-12-10T00:00:00Z.
const DECEMBER_10: Duration = Duration::from_secs(1_796_860_800);
const PASSED: &str = "TOTAL-PASSED";
const REVOKED: &str = "INDETERMINATE/REVOKED_NO_POE";
/// Room for a token.
const RESERVED: usize = 4096;

pub(crate) fn blank() -> Vec<u8> {
    one_page("", &[]).build()
}

fn roomy() -> Options {
    Options::default().time_stamp_allowance(RESERVED)
}

/// `pdf` with a document time stamp of `tsa` at `time`.
pub(crate) fn stamped_by(tsa: &str, pdf: &[u8], time: &str) -> Vec<u8> {
    let document = Document::open(pdf).unwrap();
    let pending = document.document_time_stamp(DigestAlgorithm::Sha256, RESERVED, &mut rng()).unwrap();
    let token = token_at(tsa, pending.request(), time.as_bytes());
    pending.complete(&token).unwrap()
}

fn stamped(pdf: &[u8], time: &str) -> Vec<u8> {
    stamped_by("tsa", pdf, time)
}

/// `pdf` with a time stamp at `time` in the signature of `Signature1`.
fn signature_stamped(pdf: &[u8], time: &str) -> Vec<u8> {
    let document = Document::open(pdf).unwrap();
    let request = document
        .signature_time_stamp_request("Signature1", DigestAlgorithm::Sha256, None, &mut rng())
        .unwrap();
    let token = token_at("tsa", &request, time.as_bytes());
    document.add_signature_time_stamp("Signature1", &token).unwrap()
}

/// The report of `pdf` with the certificate of the signer revoked at `REVOKED_AT`, after `change`.
fn judged_with(pdf: &[u8], change: impl Fn(Context<'_>) -> Context<'_>) -> DocumentReport {
    let signer = common::certificate("signer-rsa");
    let anchors = [common::certificate("root")];
    let mut material = ValidationMaterial::new();
    material.add_certificate(common::certificate("intermediate"));
    material.add_crl(CrlBuilder::of("root").sign());
    let crl = CrlBuilder::of("intermediate").revoking(&signer, REVOKED_AT, Some(1));
    material.add_crl(crl.sign());
    let context = Context::new(NOW).trust_anchors(&anchors).material(&material);
    Document::open(pdf).unwrap().validate(&change(context))
}

fn judged(pdf: &[u8]) -> DocumentReport {
    judged_with(pdf, |context| context)
}

fn node(signature: &SignatureReport) -> (BestSignatureTime, String) {
    let indication = signature.verdict().indication().to_string();
    (signature.best_signature_time(), indication)
}

/// The best-signature-time and the verdict of each signature, in the order of the form.
fn nodes(report: &DocumentReport) -> Vec<(BestSignatureTime, String)> {
    report.signatures().iter().map(|(_, signature)| node(signature)).collect()
}

fn unproven() -> (BestSignatureTime, String) {
    (BestSignatureTime::Now(NOW), REVOKED.to_owned())
}

fn proven(time: Duration) -> (BestSignatureTime, String) {
    (BestSignatureTime::DocumentTimeStamp(time), PASSED.to_owned())
}

#[test]
fn a_later_document_time_stamp_proves_a_time_of_the_signature() {
    let signed = sign(&blank(), &Options::default());
    assert_eq!(nodes(&judged(&signed)), [unproven()]);
    let report = judged(&stamped(&signed, BEFORE));
    assert_eq!(nodes(&report), [proven(JUST_BEFORE)]);

    let late = nodes(&judged(&stamped(&signed, REVOKED_AT)));
    let at = BestSignatureTime::DocumentTimeStamp(JUST_BEFORE + Duration::from_secs(1));
    assert_eq!(late, [(at, REVOKED.to_owned())]);
}

#[test]
fn a_document_time_stamp_that_does_not_pass_proves_nothing() {
    let signed = sign(&blank(), &Options::default());
    let sound = stamped(&signed, BEFORE);
    let untrusted = judged_with(&sound, |context| context.tsa_trust_anchors(&[]));
    assert_eq!(nodes(&untrusted), [unproven()]);
    let wrong_purpose = stamped_by("tsa-no-purpose", &signed, BEFORE);
    assert_eq!(nodes(&judged(&wrong_purpose)), [unproven()]);
}

#[test]
fn a_document_time_stamp_proves_nothing_of_a_signature_made_after_it() {
    let first = stamped(&sign(&blank(), &Options::default()), BEFORE);
    let both = sign(&first, &Options::default());
    assert_eq!(nodes(&judged(&both)), [proven(JUST_BEFORE), unproven()]);

    let all = stamped(&both, "20261219235958Z");
    let earlier = JUST_BEFORE.checked_sub(Duration::from_secs(1)).unwrap();
    assert_eq!(nodes(&judged(&all)), [proven(earlier), proven(earlier)]);
}

#[test]
fn a_document_time_stamp_proves_nothing_of_a_signature_whose_byte_range_is_not_whole() {
    let short = Foreign {
        byte_range: |c, len| vec![0, c.start, c.end, len - c.end - 7],
        ..Foreign::default()
    };
    let pdf = stamped(&short.build(common::foreign::cms), BEFORE);
    let failed = "TOTAL-FAILED/FORMAT_FAILURE".to_owned();
    assert_eq!(nodes(&judged(&pdf)), [(BestSignatureTime::Now(NOW), failed)]);
}

#[test]
fn the_earliest_proof_counts_whatever_its_kind() {
    let signed = sign(&blank(), &roomy());
    let ten = "20261210000000Z";
    let eleven = "20261211000000Z";
    let best = |signature: &str, document: [&str; 2], vouched: Duration| {
        let pdf = signature_stamped(&signed, signature);
        let pdf = document.iter().fold(pdf, |pdf, time| stamped(&pdf, time));
        let report = judged_with(&pdf, |context| context.existed_at(vouched));
        report.signatures()[0].1.best_signature_time()
    };
    let earlier = DECEMBER_10.checked_sub(Duration::from_secs(1)).unwrap();
    let of_document = BestSignatureTime::DocumentTimeStamp(DECEMBER_10);
    assert_eq!(best(eleven, [eleven, ten], DECEMBER_10), of_document);
    assert_eq!(best(eleven, [ten, eleven], NOW), of_document);
    let of_signature = BestSignatureTime::SignatureTimeStamp(DECEMBER_10);
    assert_eq!(best(ten, [eleven, ten], NOW), of_signature);
    assert_eq!(best(eleven, [eleven, ten], earlier), BestSignatureTime::Caller(earlier));
}

#[test]
fn a_document_time_stamp_before_the_validity_of_the_certificate_is_a_failure() {
    let signed = sign(&blank(), &Options::default());
    // A second before it, and its first one.
    let early = stamped(&signed, "20261021114037Z");
    let early = &judged(&early).signatures()[0].1.clone();
    assert_eq!(node(early).1, "TOTAL-FAILED/NOT_YET_VALID");
    let [cause] = early.verdict().causes() else {
        panic!("{:?}", early.verdict())
    };
    assert_eq!(*cause.kind(), FindingKind::NotYetValidAtSignatureTimeStamp);
    let time = early.best_signature_time().time();
    assert_eq!(cause.judged_at(), JudgedAt::TimeStamp(time));
    let first = stamped(&signed, "20261021114038Z");
    assert_eq!(nodes(&judged(&first))[0].1, PASSED);
}

#[test]
fn a_content_time_stamp_after_a_document_time_stamp_is_out_of_order() {
    let waiting = pending(&blank(), "signer-rsa", RSA_SHA256, &roomy()).unwrap();
    let sha256 = DigestAlgorithm::Sha256;
    let request = waiting.content_time_stamp_request(sha256, None, &mut rng()).unwrap();
    let token = token_at("tsa", &request, b"20261212000000Z");
    let waiting = waiting.content_time_stamp(&token).unwrap();
    let signed = common::pades::complete(waiting, "signer-rsa", RSA_SHA256);

    let judged = |time| judged(&stamped(&signed, time)).signatures()[0].1.clone();
    assert_eq!(node(&judged("20261213000000Z")).1, PASSED);
    let disordered = judged("20261210000000Z");
    let [cause] = disordered.verdict().causes() else {
        panic!("{:?}", disordered.verdict())
    };
    let signature_gen_time = DECEMBER_10;
    assert_eq!(*cause.kind(), FindingKind::TimestampOrderFailure { signature_gen_time });
    let order = "INDETERMINATE/TIMESTAMP_ORDER_FAILURE";
    assert_eq!(node(&disordered).1, order);
}

/// `pdf` with the signature of `Signature1` countersigned in the space it left.
fn countersigned(pdf: &[u8]) -> Vec<u8> {
    let document = Document::open(pdf).unwrap();
    let signature = document.signature_fields()[0].signature().unwrap();
    let SignatureContent::Cms(_) = signature.content() else {
        panic!("a CMS expected")
    };
    let [before, after] = signature.byte_range().unwrap() else {
        panic!("{:?}", signature.byte_range())
    };
    let pending = cades::countersign(
        signature.contents(),
        &[SignerPath::signer(0)],
        &common::certificate("signer-rsa"),
        SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256),
        SigningTime::from_unix_seconds(common::pades::SIGNING_TIME).unwrap(),
        &cades::Options::default(),
    )
    .unwrap();
    let value = common::sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
    let contents = common::hex(&pending.complete(&[value]).unwrap());
    let space = after.start - before.end - 2;
    let contents = format!("<{contents:0<space$}>");
    [&pdf[before.clone()], contents.as_bytes(), &pdf[after.clone()]].concat()
}

#[test]
fn a_document_time_stamp_covers_the_countersignatures_too() {
    let signed = countersigned(&sign(&blank(), &roomy()));
    let judged = |pdf: &[u8]| {
        let report = judged(pdf);
        let parent = &report.signatures()[0].1;
        [node(parent), node(&parent.countersignatures()[0])]
    };
    assert_eq!(judged(&signed), [unproven(), unproven()]);
    let both = [proven(JUST_BEFORE), proven(JUST_BEFORE)];
    assert_eq!(judged(&stamped(&signed, BEFORE)), both);
}
