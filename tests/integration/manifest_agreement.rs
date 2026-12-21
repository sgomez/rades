//! rades' findings on every CMS and JWS line of the manifests, against the verdict DSS gives in
//! `just oracles`; the other formats and the time-stamp lines are skipped.

use crate::common;

use std::path::{Path, PathBuf};
use std::time::Duration;

use rades::cades;
use rades::jades::{Jws, Reference};
use rades::validation::{
    Context, FindingKind, SignatureReport, SubIndication, ValidationReport,
};

/// 2026-12-31T00:00:00Z: RSA under 3000 bits is a weak algorithm from the next day.
const NOW: Duration = Duration::from_secs(1_798_675_200);
/// Formats `validate` does not read yet, by the extension of their files.
const OTHER_FORMATS: [&str; 4] = ["pdf", "xml", "asics", "asice"];

/// The verdict of a `#rades-verdict` line for an algorithm DSS verifies and rades does not.
const UNSUPPORTED_ALGORITHM: &str = "UNSUPPORTED_ALGORITHM";

/// The report and its countersignatures, all of which the manifests count as signatures.
fn nodes(report: &SignatureReport) -> Vec<&SignatureReport> {
    let children = report.countersignatures().iter().flat_map(nodes);
    std::iter::once(report).chain(children).collect()
}

/// Whether the findings of a signature are what DSS says of it.
fn agrees(verdict: &str, report: &SignatureReport) -> bool {
    let kinds = || report.findings().iter().map(rades::validation::Finding::kind);
    // DSS trusts the root of the test PKI, and rades trusts nothing.
    let mut failures = kinds()
        .filter_map(FindingKind::sub_indication)
        .filter(|sub| *sub != SubIndication::NoCertificateChainFound);
    let unverified = || kinds().any(|k| matches!(k, FindingKind::UnsupportedAlgorithm { .. }));
    if verdict == UNSUPPORTED_ALGORITHM {
        return unverified();
    }
    match verdict.split_once(':') {
        Some((_, expected)) => failures.any(|sub| sub.to_string() == expected),
        None if verdict == "TOTAL_PASSED" => failures.next().is_none() && !unverified(),
        None => failures.next().is_some(),
    }
}

/// Whether each verdict takes a distinct signature, those with a sub-indication first.
fn all_agree(mut verdicts: Vec<&str>, mut reports: Vec<&SignatureReport>) -> bool {
    verdicts.sort_by_key(|verdict| !verdict.contains(':'));
    verdicts.len() == reports.len()
        && verdicts.into_iter().all(|verdict| {
            let found = reports.iter().position(|report| agrees(verdict, report));
            found.map(|at| reports.remove(at)).is_some()
        })
}

/// The verdict of each signature of a line: as many as its `#dss-signatures` line counts or, one
/// verdict standing for all, as it has levels.
fn verdicts<'a>(manifest: &'a str, entry: &[&'a str]) -> Vec<&'a str> {
    let [file, column, levels] = entry[..3] else {
        panic!("not a signature: {entry:?}")
    };
    // Where rades differs from DSS on purpose: file, verdict, reason.
    let exception = manifest
        .lines()
        .filter_map(|line| line.strip_prefix("#rades-verdict "))
        .map(|line| line.split_whitespace().collect::<Vec<_>>())
        .find(|entry| entry[0] == file);
    if let Some(entry) = exception {
        return vec![entry[1]];
    }
    let counts = manifest
        .lines()
        .filter_map(|line| line.strip_prefix("#dss-signatures "))
        .map(|line| line.split_whitespace().collect::<Vec<_>>())
        .find(|entry| entry[0] == file);
    match counts {
        Some(entry) => {
            let count = |at: usize| entry[at].parse().unwrap();
            let mut verdicts = vec!["TOTAL_PASSED"; count(1)];
            verdicts.extend(vec!["TOTAL_FAILED"; count(2)]);
            verdicts
        }
        None if column.contains(',') => column.split(',').collect(),
        None => levels.split(',').map(|_| column).collect(),
    }
}

fn manifests() -> Vec<PathBuf> {
    let entries = |dir: &Path| {
        let paths = std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().path());
        paths.collect::<Vec<_>>()
    };
    let mut manifests: Vec<_> = entries(&common::path(""))
        .into_iter()
        .filter(|path| path.is_dir())
        .flat_map(|dir| entries(&dir))
        .filter(|path| {
            let name = path.file_name().unwrap().to_str().unwrap();
            name.starts_with("manifest") && path.extension() == Some("tsv".as_ref())
        })
        .collect();
    manifests.sort();
    manifests
}

/// Each detached content of the column, or the file whose digest stands for it, with its name.
fn contents<'a>(dir: &Path, column: Option<&&'a str>) -> Vec<(&'a str, Vec<u8>)> {
    let files = column.into_iter().flat_map(|column| column.split(','));
    let paths = files.map(|file| match file.strip_prefix("digest:") {
        Some(digest) => digest.split_once(':').unwrap().1,
        None => file,
    });
    paths
        .map(|path| {
            let name = Path::new(path).file_name().unwrap().to_str().unwrap();
            (name, std::fs::read(dir.join(path)).unwrap())
        })
        .collect()
}

fn validate(extension: &str, signature: &[u8], contents: &[(&str, Vec<u8>)]) -> ValidationReport {
    let references: Vec<_> = contents
        .iter()
        .map(|(name, bytes)| Reference::new(name, bytes))
        .collect();
    let mut context = Context::new(NOW).detached_references(&references);
    if let [(_, only)] = contents {
        context = context.detached_content(only);
    }
    match extension {
        "p7m" | "p7s" => cades::decode(signature).unwrap().validate(&context),
        "json" | "jws" => Jws::open(signature).unwrap().validate(&context),
        _ => panic!("unknown format: {extension}"),
    }
}

#[test]
fn rades_agrees_with_dss_on_every_cms_and_jws_line() {
    let mut mismatches = Vec::new();
    let mut directories = Vec::new();
    for path in manifests() {
        let dir = path.parent().unwrap();
        let manifest = std::fs::read_to_string(&path).unwrap();
        let lines = manifest.lines().filter(|l| !l.is_empty() && !l.starts_with('#'));
        for line in lines {
            let entry: Vec<_> = line.split_whitespace().collect();
            let extension = Path::new(entry[0]).extension().unwrap().to_str().unwrap();
            if OTHER_FORMATS.contains(&extension) {
                continue;
            }
            let signature = std::fs::read(dir.join(entry[0])).unwrap();
            let report = validate(extension, &signature, &contents(dir, entry.get(3)));
            let nodes = report.signatures().iter().flat_map(nodes).collect();
            if !all_agree(verdicts(&manifest, &entry), nodes) {
                mismatches.push(format!("{}: {line}\n{report:?}", dir.display()));
            }
            directories.push(dir.file_name().unwrap().to_owned());
        }
    }
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
    directories.dedup();
    assert_eq!(directories, ["autofirma", "cades", "dss", "jades", "pki"]);
}

/// The report of `cades/bb-attached-rsa-sha256.p7m`, after changing it.
fn report(change: impl FnOnce(Vec<u8>) -> Vec<u8>) -> SignatureReport {
    let signature = change(common::read("cades/bb-attached-rsa-sha256.p7m"));
    let report = cades::decode(&signature).unwrap().validate(&Context::new(NOW));
    report.signatures()[0].clone()
}

#[test]
fn an_unsupported_algorithm_agrees_with_no_verdict() {
    let sha256_with_rsa = b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b";
    let unknown = b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x7f";
    let unsupported = report(|signature| {
        let at = signature.windows(9).rposition(|w| w == sha256_with_rsa);
        let at = at.unwrap();
        [&signature[..at], unknown, &signature[at + 9..]].concat()
    });
    assert!(
        unsupported
            .findings()
            .iter()
            .any(|f| matches!(f.kind(), FindingKind::UnsupportedAlgorithm { .. }))
    );
    for verdict in ["TOTAL_PASSED", "TOTAL_FAILED", "INDETERMINATE"] {
        assert!(!agrees(verdict, &unsupported), "{verdict}");
    }
}

#[test]
fn a_verdict_agrees_only_with_its_own_findings() {
    let intact = report(|signature| signature);
    let tampered = report(|signature| {
        let content = common::read("cades/content.txt");
        let mut other = content.clone();
        other[0] ^= 1;
        common::replace(&signature, &content, &other)
    });
    for (verdict, of_intact, of_tampered) in [
        ("TOTAL_PASSED", true, false),
        ("TOTAL_FAILED", false, true),
        ("TOTAL_FAILED:HASH_FAILURE", false, true),
        ("TOTAL_FAILED:SIG_CRYPTO_FAILURE", false, false),
    ] {
        assert_eq!(agrees(verdict, &intact), of_intact, "{verdict}");
        assert_eq!(agrees(verdict, &tampered), of_tampered, "{verdict}");
    }
    let both = ["TOTAL_PASSED", "TOTAL_FAILED:HASH_FAILURE"];
    assert!(all_agree(both.to_vec(), vec![&tampered, &intact]));
    assert!(!all_agree(both.to_vec(), vec![&tampered, &tampered]));
    assert!(!all_agree(both.to_vec(), vec![&tampered]));
}
