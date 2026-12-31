//! The verdict that `validate` derives from each finding, whatever the format.

use crate::best_signature_time::expiring;
use crate::chain::{material, report, sign};
use crate::common;
use crate::manifest_agreement::{context, validate, validate_pdf};

use std::path::Path;
use std::time::Duration;

use rades::cades;
use rades::validation::{
    Context, Finding, Indication, SignatureReport, SubIndication, TimeStampReport, Verdict,
};

/// 2026-12-31T00:00:00Z.
const NOW: Duration = Duration::from_secs(1_798_675_200);
/// The detached content of the CAdES vectors.
const DETACHED: &str = "cades/content.txt";
const TOKEN: &str = "cades/bt-detached-rsa-sha256-";

/// The signature and the other time stamps of `file`, for which its chain reaches a trust anchor.
fn reports(file: &str) -> (Vec<SignatureReport>, Vec<TimeStampReport>) {
    let bytes = common::read(file);
    let extension = Path::new(file).extension().unwrap().to_str().unwrap();
    let detached = file.contains("detached").then(|| ("content.txt", common::read(DETACHED)));
    match extension {
        "pdf" => validate_pdf(&bytes, None, &context()),
        _ => validate(extension, &bytes, detached.as_slice(), &context()),
    }
}

fn signature(file: &str) -> SignatureReport {
    reports(file).0.remove(0)
}

/// The names of the kinds of `findings`.
fn names(findings: &[Finding]) -> Vec<String> {
    let kinds = findings.iter().map(|finding| format!("{:?}", finding.kind()));
    let name = |kind: String| kind.split([' ', '(', '{']).next().unwrap().to_owned();
    kinds.map(name).collect()
}

fn assert_verdict(verdict: &Verdict, indication: &str, causes: &[&str], file: &str) {
    assert_eq!(verdict.indication().to_string(), indication, "{file}");
    assert_eq!(names(verdict.causes()), causes, "{file}");
}

#[test]
fn each_finding_of_a_signature_gives_its_verdict() {
    for (file, indication, causes) in [
        ("cades/bb-attached-rsa-sha256.p7m", "TOTAL-PASSED", &[][..]),
        ("cades/bb-attached-rsa-sha256-no-message-digest.p7m", "TOTAL-FAILED/FORMAT_FAILURE", &["FormatFailure"]),
        ("pki/cades-bb-tampered.p7m", "TOTAL-FAILED/HASH_FAILURE", &["HashFailure"]),
        ("cades/bt-detached-rsa-sha256-tampered.p7m", "TOTAL-FAILED/SIG_CRYPTO_FAILURE", &["SigCryptoFailure"]),
        (
            "cades/bb-attached-rsa-sha256-other-certificate-digest.p7m",
            "INDETERMINATE/NO_SIGNING_CERTIFICATE_FOUND",
            &["NoSigningCertificateFound"],
        ),
        (
            "cades/bb-attached-rsa-sha256-no-signing-time.p7m",
            "INDETERMINATE/SIG_CONSTRAINTS_FAILURE",
            &["NoClaimedSigningTime"],
        ),
        (
            "cades/bb-attached-rsa-sha256-claimed-before-certificate.p7m",
            "INDETERMINATE/SIG_CONSTRAINTS_FAILURE",
            &["ClaimedSigningTimeOutsideCertificate"],
        ),
        (
            "cades/bb-attached-rsa-sha256-expired.p7m",
            "INDETERMINATE/OUT_OF_BOUNDS_NOT_REVOKED",
            &["OutsideCertificateValidity"],
        ),
        (
            "cades/bb-attached-rsa-sha256-not-yet-valid.p7m",
            "TOTAL-FAILED/NOT_YET_VALID",
            &["OutsideCertificateValidity"],
        ),
        (
            "cades/bb-attached-ecdsa-sha1.p7m",
            "INDETERMINATE/CRYPTO_CONSTRAINTS_FAILURE_NO_POE",
            &["WeakAlgorithm", "WeakAlgorithm"],
        ),
        (
            "cades/bb-attached-ecdsa-sha256-issued-sha1.p7m",
            "INDETERMINATE/CRYPTO_CONSTRAINTS_FAILURE_NO_POE",
            &["WeakAlgorithm"],
        ),
        (
            "jades/flattened-ed25519-weak-key.json",
            "INDETERMINATE/CRYPTO_CONSTRAINTS_FAILURE",
            &["WeakKey"],
        ),
        (
            "xades/manifest-member-not-given.xml",
            "INDETERMINATE/CUSTOM",
            &["ManifestMemberNotGiven"; 2],
        ),
        ("xades/enveloped-general-xpath.xml", "INDETERMINATE/CUSTOM", &["UnsupportedAlgorithm"]),
        (
            "pades/not-allowed-certified-1-page-altered.pdf",
            "INDETERMINATE/SIG_CONSTRAINTS_FAILURE",
            &["ChangeNotAllowed"],
        ),
        ("pades/not-analysed-end.pdf", "INDETERMINATE/CUSTOM", &["RevisionNotAnalysed"]),
    ] {
        let report = signature(file);
        assert_verdict(report.verdict(), indication, causes, file);
    }
}

#[test]
fn each_finding_of_a_time_stamp_gives_its_own_verdict_and_not_that_of_the_signature() {
    for (name, indication, causes) in [
        ("tsa-other-name", "TOTAL-PASSED", &[][..]),
        ("foreign", "TOTAL-FAILED/HASH_FAILURE", &["HashFailure"]),
        ("token-tampered", "TOTAL-FAILED/SIG_CRYPTO_FAILURE", &["SigCryptoFailure"]),
        ("not-token", "TOTAL-FAILED/FORMAT_FAILURE", &["FormatFailure"]),
        (
            "tsa-nocert",
            "INDETERMINATE/NO_SIGNING_CERTIFICATE_FOUND",
            &["NoSigningCertificateFound", "NoCertificateChainFound"],
        ),
        ("tsa-no-purpose", "INDETERMINATE/CHAIN_CONSTRAINTS_FAILURE", &["NotTimeStampingCertificate"]),
        ("imprint-sha1", "INDETERMINATE/CRYPTO_CONSTRAINTS_FAILURE_NO_POE", &["WeakAlgorithm"]),
    ] {
        let file = format!("{TOKEN}{name}.p7m");
        let report = signature(&file);
        let [stamp] = report.signature_time_stamps() else {
            panic!("one time stamp expected")
        };
        assert_verdict(stamp.verdict(), indication, causes, &file);
        assert_verdict(report.verdict(), "TOTAL-PASSED", &[], &file);
    }
}

#[test]
fn a_finding_that_only_informs_is_reported_and_is_no_cause() {
    for (file, finding) in [
        ("cades/bb-attached-rsa-sha256-issuer-serial.p7m", "IssuerSerialMismatch"),
        ("cades/bb-attached-rsa-sha256-no-signing-certificate.p7m", "NoSigningCertificateReference"),
        ("cades/bb-attached-rsa-sha256-two-signing-certificates.p7m", "SeveralSigningCertificateReferences"),
        ("jades/flattened-rs256-other-kid.json", "KeyIdentifierMismatch"),
    ] {
        let report = signature(file);
        assert_eq!(names(report.findings()), [finding], "{file}");
        assert_verdict(report.verdict(), "TOTAL-PASSED", &[], file);
    }
    let report = signature(&format!("{TOKEN}tsa-other-name.p7m"));
    let stamp = &report.signature_time_stamps()[0];
    assert_eq!(names(stamp.findings()), ["TsaNameMismatch"]);
}

#[test]
fn without_anchors_an_altered_signature_fails_and_an_intact_one_does_not_pass() {
    let verdict = |file: &str, context: &Context<'_>| {
        let report = cades::decode(&common::read(file)).unwrap().validate(context);
        report.signatures()[0].verdict().clone()
    };
    let context = Context::new(NOW);
    let no_chain = Indication::Indeterminate(SubIndication::NoCertificateChainFound);
    let intact = verdict("cades/bb-attached-rsa-sha256.p7m", &context);
    assert_eq!(intact.indication(), no_chain);
    let altered = verdict("pki/cades-bb-tampered.p7m", &context);
    let failed = Indication::TotalFailed(SubIndication::HashFailure);
    assert_eq!(altered.indication(), failed);
    assert_eq!(names(altered.causes()), ["HashFailure", "NoCertificateChainFound"]);

    let file = "cades/bb-detached-rsa-sha256.p7m";
    let missing = Indication::Indeterminate(SubIndication::SignedDataNotFound);
    assert_eq!(verdict(file, &context).indication(), missing);
}

#[test]
fn the_first_step_that_does_not_pass_gives_the_indication() {
    // SHA-1 is weak in the acceptance, after the chain, though it was found before.
    let sha1 = common::read("cades/bb-attached-ecdsa-sha1.p7m");
    let report = cades::decode(&sha1).unwrap().validate(&Context::new(NOW));
    let report = &report.signatures()[0];
    let file = "SHA-1 with no anchor";
    assert_eq!(names(report.findings()), ["WeakAlgorithm", "WeakAlgorithm", "NoCertificateChainFound"]);
    let causes = ["NoCertificateChainFound", "WeakAlgorithm", "WeakAlgorithm"];
    assert_verdict(report.verdict(), "INDETERMINATE/NO_CERTIFICATE_CHAIN_FOUND", &causes, file);

    // Within the step of the chain, the failure wins.
    let early = common::read("cades/bb-attached-rsa-sha256-not-yet-valid.p7m");
    let report = cades::decode(&early).unwrap().validate(&Context::new(NOW));
    let causes = ["OutsideCertificateValidity", "NoCertificateChainFound"];
    let verdict = report.signatures()[0].verdict();
    assert_verdict(verdict, "TOTAL-FAILED/NOT_YET_VALID", &causes, "no anchor and not yet valid");
}

#[test]
fn a_broken_countersignature_leaves_the_verdict_of_its_parent_alone() {
    let report = signature("cades/bb-attached-rsa-countersign-ecdsa-tampered.p7m");
    assert_verdict(report.verdict(), "TOTAL-PASSED", &[], "the parent");
    let countersignature = report.countersignatures()[0].verdict();
    let failed = "TOTAL-FAILED/SIG_CRYPTO_FAILURE";
    assert_verdict(countersignature, failed, &["SigCryptoFailure"], "the countersignature");
}

#[test]
fn a_document_time_stamp_has_a_verdict_with_what_the_format_found_of_it() {
    for (file, indication, causes) in [
        ("pades/validate-stamp.pdf", "TOTAL-PASSED", &[][..]),
        ("pades/validate-stamp-byte-range.pdf", "TOTAL-FAILED/FORMAT_FAILURE", &["FormatFailure"]),
    ] {
        let (_, stamps) = reports(file);
        assert_verdict(stamps[0].verdict(), indication, causes, file);
    }
}

#[test]
fn an_imprint_weak_at_its_own_time_counts_even_if_it_is_reliable_now() {
    // 2012-07-01T00:00:00Z, when SHA-1 still was, and the token is from much later.
    let context = Context::new(Duration::from_secs(1_341_100_800));
    let signature = common::read(&format!("{TOKEN}imprint-sha1.p7m"));
    let report = cades::decode(&signature).unwrap().validate(&context);
    let stamp = &report.signatures()[0].signature_time_stamps()[0];
    assert!(names(stamp.verdict().causes()).contains(&"WeakAlgorithm".to_owned()));
}

#[test]
fn a_certificate_is_valid_from_its_first_second() {
    let expired = expiring("signer-rsa", "intermediate", b"261220000000Z");
    let anchors = [common::certificate("root")];
    let material = material([common::certificate("intermediate")]);
    let context = Context::new(NOW).trust_anchors(&anchors);
    let context = context.material(&material).existed_at(expired.not_before());
    let report = report(&sign(&expired, Vec::new()), &context);
    assert_eq!(report.verdict().indication(), Indication::TotalPassed);
}
