//! What `Container::validate` finds of a CAdES signature that two `ASiCManifest`s name.

use crate::asic_validate_e_cades::{
    HELLO, MANIFEST, SHA1, SIGNATURE, manifest_of, weak_sha1, past_the_limit, validate_stored, altered, altered_manifest, co_signed_and_countersigned, detached,
    findings, listed, manifest, missing, validate,
};
use crate::cades_validate::kinds;
use crate::common;

use common::cms::{signer_infos, with_signer_infos};
use common::legacy::{Hash, Scheme, sign_without_attributes};
use rades::validation::{
    DigestCheck, FileReport, FindingKind, FormatFault, SignatureFileReport, SignatureReport,
};

const SECOND: &str = "META-INF/ASiCManifest002.xml";

fn ambiguous() -> FindingKind {
    let fault = FormatFault::SeveralAsicManifests;
    FindingKind::FormatFailure { fault }
}

/// The entry of `signature`, which both manifests name.
fn judged(first: &[u8], second: &[u8], signature: &[u8]) -> SignatureFileReport {
    let files = [
        HELLO,
        (MANIFEST, first),
        (SECOND, second),
        (SIGNATURE, signature),
    ];
    validate(&files).files()[0].clone()
}

/// One manifest with a missing file and one with an altered file.
fn faulty() -> [Vec<u8>; 2] {
    [("missing.txt", &b""[..]), ("hello.txt", b"other")].map(|file| manifest(SIGNATURE, &[file]))
}

#[test]
fn a_signature_that_two_manifests_name_is_a_format_failure_of_every_signer() {
    let first = manifest(SIGNATURE, &[HELLO]);
    let second = manifest(SIGNATURE, &[("/hello.txt", HELLO.1)]);
    let signature = co_signed_and_countersigned(&detached(&first), &first);
    let file = judged(&first, &second, &signature);
    assert_eq!(findings(&file), [[ambiguous()], [ambiguous()]]);
    let FileReport::Cades(report) = file.report() else {
        panic!("{file:?}")
    };
    let countersignatures = report.signatures().iter().flat_map(SignatureReport::countersignatures);
    assert_eq!(countersignatures.map(kinds).collect::<Vec<_>>(), [[]]);
}

#[test]
fn a_signer_is_judged_over_the_manifest_whose_digest_it_carries() {
    let [first, second] = faulty();
    let file = judged(&first, &second, &detached(&first));
    assert_eq!(findings(&file), [[ambiguous(), missing("missing.txt")]]);
    let file = judged(&first, &second, &detached(&second));
    assert_eq!(findings(&file), [[ambiguous(), altered("hello.txt")]]);
    assert_eq!(
        listed(&file),
        [
            (MANIFEST, vec![("missing.txt", DigestCheck::NotFound)]),
            (SECOND, vec![("hello.txt", DigestCheck::Differs)]),
        ]
    );
}

#[test]
fn two_signers_of_one_file_are_each_judged_over_their_own_manifest() {
    let [first, second] = faulty();
    let signature = detached(&second);
    let infos = [&signature, &detached(&first)].map(|file| signer_infos(file)[0].clone());
    let file = judged(&first, &second, &with_signer_infos(&signature, &infos));
    let mut found = findings(&file);
    // DER orders the signers by their bytes.
    found.sort_by_key(|kinds| kinds.contains(&altered("hello.txt")));
    assert_eq!(
        found,
        [
            [ambiguous(), missing("missing.txt")],
            [ambiguous(), altered("hello.txt")],
        ]
    );
}

#[test]
fn a_signer_whose_digest_matches_no_manifest_is_judged_over_the_first() {
    let [first, second] = faulty();
    let file = judged(&first, &second, &detached(b"other"));
    assert_eq!(
        findings(&file),
        [[altered_manifest(), ambiguous(), missing("missing.txt")]]
    );
}

#[test]
fn a_signer_without_signed_attributes_carries_no_digest_so_it_is_judged_over_the_first() {
    let [first, second] = faulty();
    let signature = sign_without_attributes("signer-rsa", Scheme::Pkcs1, Hash::Sha256, &second);
    let found = findings(&judged(&first, &second, &signature)).concat();
    for kind in [
        FindingKind::SigCryptoFailure,
        ambiguous(),
        missing("missing.txt"),
    ] {
        assert!(found.contains(&kind), "{found:?}");
    }
}

#[test]
fn a_manifest_that_is_not_xml_does_not_make_a_signature_ambiguous() {
    let first = manifest(SIGNATURE, &[HELLO]);
    let file = judged(&first, b"not xml", &detached(&first));
    assert_eq!(findings(&file), [[]]);
}

#[test]
fn a_weak_digest_is_a_finding_only_of_the_signers_of_its_manifest() {
    let sha1 = ("hello.txt", SHA1, Hash::Sha1.digest(HELLO.1));
    let first = manifest_of(SIGNATURE, &[sha1]);
    let second = manifest(SIGNATURE, &[HELLO]);
    let file = judged(&first, &second, &detached(&first));
    assert_eq!(findings(&file), [[ambiguous(), weak_sha1()]]);
    let file = judged(&first, &second, &detached(&second));
    assert_eq!(findings(&file), [[ambiguous()]]);
}

#[test]
fn a_signer_past_the_limit_is_still_ambiguous() {
    let uris: Vec<_> = (0..1500).map(|n| format!("{n:0>3000}")).collect();
    let references: Vec<(&str, &[u8])> = uris.iter().map(|uri| (uri.as_str(), HELLO.1)).collect();
    let first = manifest(SIGNATURE, &[HELLO]);
    let second = manifest(SIGNATURE, &references);
    let signature = detached(&second);
    let files = [
        HELLO,
        (MANIFEST, &first),
        (SECOND, &second),
        (SIGNATURE, &signature),
    ];
    let report = validate_stored(&files);
    assert_eq!(findings(&report.files()[0]), [[ambiguous(), past_the_limit()]]);
}
