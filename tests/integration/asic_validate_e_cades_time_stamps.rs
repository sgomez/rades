//! What `Container::validate` finds of the time stamps of an ASiC-E, each over the `ASiCManifest`
//! that names it and the files that lists.

use crate::asic_validate_e_cades::{
    HELLO, MANIFEST, SHA1, SIGNATURE, altered, altered_manifest, detached, findings, listed,
    manifest, manifest_of, missing, past_the_limit, unsupported, validate, validate_stored,
    weak_sha1,
};
use crate::cades_validate::NOW;
use crate::common;

use common::legacy::Hash;
use common::token::Token;
use rades::validation::{
    DigestCheck, FileReport, FindingKind, FormatFault, SignatureFileReport, SignedObject,
};

const TIME_STAMP: &str = "META-INF/timestamp.tst";

fn token(data: &[u8]) -> Vec<u8> {
    Token::over(data, NOW.as_secs()).sign()
}

/// The findings of a time-stamp file, but the chain that is never found.
fn found(file: &SignatureFileReport) -> Vec<FindingKind> {
    let FileReport::TimeStamp(report) = file.report() else {
        panic!("{file:?}")
    };
    let kinds = report.findings().iter().map(|f| f.kind().clone());
    kinds
        .filter(|kind| *kind != FindingKind::NoCertificateChainFound)
        .collect()
}

/// The entry of a time stamp of `stamped`, which `manifest` names.
fn judged(manifest: &[u8], stamped: &[u8]) -> SignatureFileReport {
    let token = token(stamped);
    let files = [HELLO, (MANIFEST, manifest), (TIME_STAMP, &token)];
    validate(&files).files()[0].clone()
}

#[test]
fn a_time_stamp_over_the_manifest_that_names_it_has_no_finding_and_gives_what_it_lists() {
    let manifest = manifest(TIME_STAMP, &[HELLO]);
    let file = judged(&manifest, &manifest);
    assert_eq!(found(&file), []);
    assert_eq!(
        listed(&file),
        [(MANIFEST, vec![("hello.txt", DigestCheck::Matches)])]
    );
}

#[test]
fn an_altered_manifest_is_a_hash_failure_over_the_content() {
    let file = judged(&manifest(TIME_STAMP, &[HELLO]), b"before");
    assert_eq!(found(&file), [altered_manifest()]);
}

/// The findings of a time stamp of `manifest` itself.
fn over(manifest: &[u8]) -> Vec<FindingKind> {
    found(&judged(manifest, manifest))
}

#[test]
fn an_altered_missing_or_outside_file_is_a_finding_of_the_time_stamp() {
    let manifest = manifest(
        TIME_STAMP,
        &[("hello.txt", b"before"), ("missing.txt", b""), ("../hello.txt", HELLO.1)],
    );
    assert_eq!(
        over(&manifest),
        [altered("hello.txt"), missing("missing.txt"), missing("../hello.txt")]
    );
}

#[test]
fn a_manifest_that_does_not_conform_is_a_format_failure_of_the_time_stamp() {
    let twice = manifest(TIME_STAMP, &[HELLO, ("/hello.txt", HELLO.1)]);
    let name = MANIFEST.into();
    let fault = FormatFault::NonconformantAsicManifest { name };
    assert_eq!(over(&twice), [FindingKind::FormatFailure { fault }]);
}

#[test]
fn the_digest_algorithms_of_the_manifest_are_judged_for_the_time_stamp() {
    let unknown = "urn:example:digest";
    let manifest = manifest_of(
        TIME_STAMP,
        &[
            ("hello.txt", SHA1, Hash::Sha1.digest(HELLO.1)),
            ("/other", unknown, Vec::new()),
        ],
    );
    let files = [
        HELLO,
        ("other", HELLO.1),
        (MANIFEST, &manifest),
        (TIME_STAMP, &token(&manifest)),
    ];
    assert_eq!(
        found(&validate(&files).files()[0]),
        [weak_sha1(), unsupported(unknown)]
    );
}

#[test]
fn a_time_stamp_past_the_limit_of_the_container_says_so() {
    let uris: Vec<_> = (0..1500).map(|n| format!("{n:0>3000}")).collect();
    let references: Vec<(&str, &[u8])> = uris.iter().map(|uri| (uri.as_str(), HELLO.1)).collect();
    let manifest = manifest(TIME_STAMP, &references);
    let token = token(&manifest);
    let files = [HELLO, (MANIFEST, &manifest), (TIME_STAMP, &token)];
    assert_eq!(found(&validate_stored(&files).files()[0]), [past_the_limit()]);
}

const SECOND: &str = "META-INF/ASiCManifest002.xml";

fn ambiguous() -> FindingKind {
    let fault = FormatFault::SeveralAsicManifests;
    FindingKind::FormatFailure { fault }
}

#[test]
fn a_time_stamp_that_two_manifests_name_is_judged_over_the_one_its_imprint_matches() {
    let [first, second] = [("missing.txt", &b""[..]), ("hello.txt", b"other")]
        .map(|file| manifest(TIME_STAMP, &[file]));
    let judged = |stamped: &[u8]| {
        let token = token(stamped);
        let files = [
            HELLO,
            (MANIFEST, &first),
            (SECOND, &second),
            (TIME_STAMP, &token),
        ];
        validate(&files).files()[0].clone()
    };
    assert_eq!(found(&judged(&first)), [ambiguous(), missing("missing.txt")]);
    let file = judged(&second);
    assert_eq!(found(&file), [ambiguous(), altered("hello.txt")]);
    assert_eq!(
        listed(&file),
        [
            (MANIFEST, vec![("missing.txt", DigestCheck::NotFound)]),
            (SECOND, vec![("hello.txt", DigestCheck::Differs)]),
        ]
    );
    assert_eq!(
        found(&judged(b"neither")),
        [altered_manifest(), ambiguous(), missing("missing.txt")]
    );
}

const ARCHIVE: &str = "META-INF/ASiCArchiveManifest.xml";

fn unsigned() -> FindingKind {
    let object = SignedObject::Content;
    FindingKind::SignedDataNotFound { object }
}

fn unnamed() -> FindingKind {
    let fault = FormatFault::MissingAsicManifest;
    FindingKind::FormatFailure { fault }
}

#[test]
fn a_time_stamp_that_only_an_archive_manifest_names_does_not_lack_a_manifest() {
    let archive = manifest(&format!("/{TIME_STAMP}"), &[("hello.txt", b"not read")]);
    let token = token(&archive);
    let files = [HELLO, (ARCHIVE, &archive), (TIME_STAMP, &token)];
    let report = validate(&files);
    let file = &report.files()[0];
    assert_eq!(found(file), [unsigned()]);
    assert_eq!(listed(file), []);
}

#[test]
fn a_time_stamp_that_no_manifest_names_still_lacks_one() {
    let other = manifest("META-INF/other.tst", &[HELLO]);
    let token = token(b"data");
    for (name, bytes) in [(MANIFEST, &b"not xml"[..]), (ARCHIVE, &other)] {
        let files = [HELLO, (name, bytes), (TIME_STAMP, &token)];
        assert_eq!(
            found(&validate(&files).files()[0]),
            [unsigned(), unnamed()],
            "{name}"
        );
    }
}

#[test]
fn a_signature_that_only_an_archive_manifest_names_lacks_a_manifest() {
    let archive = manifest(SIGNATURE, &[HELLO]);
    let signature = detached(&archive);
    let files = [HELLO, (ARCHIVE, &archive), (SIGNATURE, &signature)];
    assert_eq!(
        findings(&validate(&files).files()[0]),
        [[unsigned(), unnamed()]]
    );
}

#[test]
fn a_signature_and_a_time_stamp_with_their_manifests_are_both_read_in_full() {
    let signed = manifest(SIGNATURE, &[HELLO]);
    let signature = detached(&signed);
    let name = "META-INF/ASiCManifest002.xml";
    let stamped = manifest(TIME_STAMP, &[(SIGNATURE, &signature)]);
    let token = token(&stamped);
    let report = validate(&[
        HELLO,
        (MANIFEST, &signed),
        (SIGNATURE, &signature),
        (name, &stamped),
        (TIME_STAMP, &token),
    ]);
    let [first, second] = report.files() else {
        panic!("{report:?}")
    };
    assert_eq!(findings(first), [[]]);
    assert_eq!(found(second), []);
    let matches = DigestCheck::Matches;
    assert_eq!(listed(first), [(MANIFEST, vec![("hello.txt", matches)])]);
    assert_eq!(listed(second), [(name, vec![(SIGNATURE, matches)])]);
}

#[test]
fn a_file_that_is_not_a_token_has_the_findings_of_its_manifest() {
    let manifest = manifest(TIME_STAMP, &[("missing.txt", b"")]);
    let report = validate(&[HELLO, (MANIFEST, &manifest), (TIME_STAMP, b"tst")]);
    let fault = FormatFault::NotTimeStampToken;
    assert_eq!(
        found(&report.files()[0]),
        [FindingKind::FormatFailure { fault }, missing("missing.txt")]
    );
}
