//! The constraints of the caller in every format, and what none of them relaxes.

use crate::asic_validate_e_cades::{HELLO, MANIFEST, SIGNATURE, detached, manifest_of};
use crate::cades_validate_chronology::signed;
use crate::common;
use crate::manifest_agreement::{context, validate, validate_pdf};
use crate::pades_validate_document_time_stamps::blank;

use std::time::Duration;

use common::legacy::Hash;
use common::pades::{RSA_SHA256, sign_with};
use common::zip::{Item, Zip};
use rades::asic::Container;
use rades::jades::{self, Jws, Payload, Serialization};
use rades::pades;
use rades::validation::{
    Constraints, Context, DatedAlgorithm, FindingKind, Indication, SignatureReport, SubIndication,
};
use rades::{SigningTime, cades, xades};

/// 2026-10-21T12:00:00Z, when the signatures say they were made.
const SIGNED: u64 = 1_792_584_000;
const DAY: Duration = Duration::from_secs(86_400);
/// 2026-12-10T00:00:00Z.
const DECEMBER_10: Duration = Duration::from_secs(1_796_860_800);
/// 2100-01-01T00:00:00Z.
const FAR: Duration = Duration::from_secs(4_102_444_800);
const RSA_2048: &str = "signer-rsa-2048";

/// With everything relaxed as far as it goes.
fn relaxed() -> Constraints {
    Constraints::new()
        .with_maximum_age(Duration::MAX)
        .with_optional_revocation_data()
        .with_end_date(DatedAlgorithm::Rsa1900To2999, FAR)
        .with_end_date(DatedAlgorithm::Sha224, FAR)
}

fn detached_content() -> Vec<(&'static str, Vec<u8>)> {
    vec![("content.txt", common::read("cades/content.txt"))]
}

/// The report of the first signature of `file`, judged like those of the manifests.
fn judged(file: &str, constraints: Option<Constraints>) -> SignatureReport {
    let context = constraints.map_or(context(), |constraints| context().constraints(constraints));
    let bytes = common::read(file);
    let (_, extension) = file.rsplit_once('.').unwrap();
    let detached = if file.contains("detached") { detached_content() } else { Vec::new() };
    let (mut signatures, _) = match extension {
        "pdf" => validate_pdf(&bytes, None, &context),
        _ => validate(extension, &bytes, &detached, &context),
    };
    signatures.remove(0)
}

#[test]
fn the_strict_constraints_are_the_default() {
    for file in ["cades/bb-attached-ecdsa-sha1.p7m", "cades/bt-detached-rsa-sha256.p7m"] {
        let default = judged(file, None);
        assert_eq!(judged(file, Some(Constraints::new())), default, "{file}");
        assert_eq!(default.verdict().waived(), [], "{file}");
    }
    let strict = Constraints::new();
    assert_eq!(strict, Constraints::default());
    assert_eq!(strict.maximum_age(), None);
    assert!(strict.requires_revocation_data());
    // 2026-12-31 and 2028-12-31, at 00:00 UTC.
    assert_eq!(strict.end_date(DatedAlgorithm::Rsa1900To2999).as_secs(), 1_798_675_200);
    assert_eq!(strict.end_date(DatedAlgorithm::Sha224).as_secs(), 1_861_833_600);
}

#[test]
fn every_report_has_the_constraints_used() {
    let read = |name: &str| common::read(&format!("revocation/bt.{name}"));
    for constraints in [Constraints::default(), relaxed()] {
        let context = Context::new(DECEMBER_10).constraints(constraints);
        let found = [
            cades::decode(&read("p7m")).unwrap().validate(&context).constraints(),
            pades::Document::open(&read("pdf")).unwrap().validate(&context).constraints(),
            Jws::open(&read("jws")).unwrap().validate(&context).constraints(),
            xades::Document::open(&read("xml")).unwrap().validate(&context).constraints(),
            Container::open(&read("asics")).unwrap().validate(&context).unwrap().constraints(),
        ];
        assert_eq!(found, [constraints; 5]);
    }
    let used = relaxed();
    assert_eq!(used.maximum_age(), Some(Duration::MAX));
    assert!(!used.requires_revocation_data());
    assert_eq!(used.end_date(DatedAlgorithm::Sha224), FAR);
}

#[test]
fn nothing_else_is_relaxed() {
    for file in [
        "cades/bb-attached-ecdsa-sha1.p7m",
        "cades/bb-attached-ecdsa-sha256-issued-sha1.p7m",
        "cades/bb-attached-rsa-1024-sha256.p7m",
        "cades/bb-attached-rsa-512-sha256.p7m",
        "cades/bb-attached-rsa-sha256-reference-sha1.p7m",
        "cades/bb-attached-rsa-sha256-no-message-digest.p7m",
        "pki/cades-bb-tampered.p7m",
        "cades/bt-detached-rsa-sha256-tampered.p7m",
        "cades/bb-attached-rsa-sha256-not-yet-valid.p7m",
        "cades/bb-attached-rsa-sha256-expired.p7m",
        "cades/bb-attached-rsa-sha256-no-signing-time.p7m",
        "cades/bb-attached-rsa-sha256-claimed-before-certificate.p7m",
        "jades/flattened-ed25519-weak-key.json",
        "xades/enveloped-general-xpath.xml",
        "pades/not-allowed-certified-1-page-altered.pdf",
    ] {
        let strict = judged(file, None);
        assert_ne!(strict.verdict().indication(), Indication::TotalPassed, "{file}");
        let relaxed = judged(file, Some(relaxed()));
        assert_eq!(relaxed.findings(), strict.findings(), "{file}");
        assert_eq!(relaxed.verdict(), strict.verdict(), "{file}");
    }
}

#[test]
fn a_failure_goes_before_what_is_waived() {
    let file = common::read("cades/content.txt");
    let signature = signed(RSA_2048, SIGNED, None);
    let context = context().constraints(relaxed()).detached_content(b"other");
    let report = cades::decode(&signature).unwrap().validate(&context);
    let verdict = report.signatures()[0].verdict();
    assert_eq!(verdict.indication(), Indication::TotalFailed(SubIndication::HashFailure));
    let late = Context::new(FAR).constraints(relaxed()).detached_content(&file);
    let report = cades::decode(&signature).unwrap().validate(&late);
    let verdict = report.signatures()[0].verdict();
    let no_chain = Indication::Indeterminate(SubIndication::NoCertificateChainFound);
    assert_eq!((verdict.indication(), verdict.waived().len()), (no_chain, 1));
}

fn jws() -> Vec<u8> {
    let pending = jades::sign(
        Payload::Attached(b"hello"),
        Serialization::Flattened,
        &common::certificate(RSA_2048),
        RSA_SHA256,
        SigningTime::from_unix_seconds(SIGNED).unwrap(),
        &jades::Options::default(),
    )
    .unwrap();
    let value = common::sign_rsa_pkcs1(RSA_2048, &pending.data_to_sign()[0]);
    pending.complete(&[value]).unwrap()
}

/// A container whose `ASiCManifest` has a SHA-224 in place of its signature's.
fn container() -> Vec<u8> {
    let (name, bytes) = HELLO;
    let sha224 = "http://www.w3.org/2001/04/xmldsig-more#sha224";
    let manifest = manifest_of(SIGNATURE, &[(name, sha224, Hash::Sha224.digest(bytes))]);
    let signature = detached(&manifest);
    Zip::new(vec![
        Item::stored("mimetype", b"application/vnd.etsi.asic-e+zip"),
        Item::deflated(name, bytes),
        Item::deflated(MANIFEST, &manifest),
        Item::deflated(SIGNATURE, &signature),
    ])
    .bytes()
}

#[test]
fn every_format_is_held_to_the_dates_of_the_caller() {
    let constraints = Constraints::new()
        .with_end_date(DatedAlgorithm::Rsa1900To2999, DECEMBER_10)
        .with_end_date(DatedAlgorithm::Sha224, DECEMBER_10);
    let pdf = sign_with(&blank(), RSA_2048, RSA_SHA256, &pades::Options::default());
    let (cms, jws) = (signed(RSA_2048, SIGNED, None), jws());
    let xml = common::read("xades/algorithms-rsa-sha224.xml");
    let container = container();
    for (extension, signature) in
        [("p7m", &cms), ("pdf", &pdf), ("json", &jws), ("xml", &xml), ("asice", &container)]
    {
        let ends = |now| -> Vec<_> {
            let context = Context::new(now).constraints(constraints);
            let (signatures, _) = match extension {
                "pdf" => validate_pdf(signature, None, &context),
                "p7m" => validate(extension, signature, &detached_content(), &context),
                _ => validate(extension, signature, &[], &context),
            };
            let findings = signatures[0].findings().iter().map(|finding| finding.kind().clone());
            let ends = findings.filter_map(|kind| match kind {
                FindingKind::WeakAlgorithm { end_date, .. } => Some(end_date),
                _ => None,
            });
            ends.collect()
        };
        assert_eq!(ends(DECEMBER_10), [], "{extension}");
        let weak = ends(DECEMBER_10 + DAY);
        assert!(!weak.is_empty() && weak.iter().all(|end| *end == Some(DECEMBER_10)), "{extension}");
    }
}
