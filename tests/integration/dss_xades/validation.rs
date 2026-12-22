//! Validates each signature of those files and compares it with what DSS verifies.
//!
//! `oracles/dss/CorpusXades.java` says which signatures DSS verifies. A file with one that rades
//! does not verify needs a line in `reasons.tsv`, `file reason`, and each line such a file.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use base64ct::{Base64, Encoding as _};
use rades::validation::{Context, FindingKind, Material, SignatureReport};
use rades::xades::{Document, Signature};

use crate::cades_validate::NOW;

const REASONS: &str = include_str!("reasons.tsv");

/// A signature, as its file and its value.
type Verified<'a> = (&'a str, &'a [u8]);

/// The files with a signature that DSS verifies and rades does not.
fn unverified(dss: &[Verified<'_>], rades: &[Verified<'_>]) -> BTreeSet<String> {
    let mut left = rades.to_vec();
    let mut files = BTreeSet::new();
    for signature in dss {
        match left.iter().position(|found| found == signature) {
            Some(at) => {
                left.swap_remove(at);
            }
            None => {
                files.insert(signature.0.to_owned());
            }
        }
    }
    files
}

fn reasons(list: &str) -> BTreeMap<&str, &str> {
    let lines = list.lines().map(|line| {
        let (file, reason) = line.split_once('\t').unwrap_or_else(|| panic!("no reason: {line}"));
        assert!(!reason.trim().is_empty(), "no reason: {line}");
        (file, reason)
    });
    lines.collect()
}

/// The files with no reason and the reasons with no file.
fn mismatches(files: &BTreeSet<String>, reasons: &BTreeMap<&str, &str>) -> Vec<String> {
    let unexplained = files.iter().filter(|file| !reasons.contains_key(file.as_str()));
    let unexplained = unexplained.map(|file| format!("no reason: {file}"));
    let unneeded = reasons.keys().filter(|file| !files.contains(**file));
    let unneeded = unneeded.map(|file| format!("no longer needed: {file}"));
    unexplained.chain(unneeded).collect()
}

/// The variant of `value`, without what it carries from the file.
fn variant(value: &impl std::fmt::Debug) -> String {
    let written = format!("{value:?}");
    let name = written.split([' ', '(']).next().unwrap_or_default();
    name.to_owned()
}

/// What the totals call a finding.
fn name(kind: &FindingKind) -> String {
    match kind {
        FindingKind::FormatFailure { fault } => format!("FormatFailure {}", variant(fault)),
        FindingKind::HashFailure { object } => format!("HashFailure of {}", variant(object)),
        FindingKind::SignedDataNotFound { object } => {
            format!("SignedDataNotFound of {}", variant(object))
        }
        FindingKind::UnsupportedAlgorithm { material, .. } => {
            format!("UnsupportedAlgorithm of {material:?}")
        }
        FindingKind::WeakAlgorithm { material, .. } => format!("WeakAlgorithm of {material:?}"),
        kind => variant(kind),
    }
}

/// Whether the finding means that the value or a reference was not verified.
fn is_unverified(kind: &FindingKind) -> bool {
    matches!(
        kind,
        FindingKind::HashFailure { .. }
            | FindingKind::SigCryptoFailure
            | FindingKind::SignedDataNotFound { .. }
            | FindingKind::FormatFailure { .. }
            | FindingKind::WorkLimitReached { .. }
            | FindingKind::UnsupportedAlgorithm {
                material: Material::SignatureValue
                    | Material::MessageDigest
                    | Material::Transform,
                ..
            }
    )
}

/// Each signature of a tree with its report.
fn nodes<'a>(
    signature: &'a Signature,
    report: &'a SignatureReport,
    found: &mut Vec<(&'a Signature, &'a SignatureReport)>,
) {
    found.push((signature, report));
    let countersignatures = signature.countersignatures().iter();
    for (signature, report) in countersignatures.zip(report.countersignatures()) {
        nodes(signature, report, found);
    }
}

#[derive(Default)]
struct Totals {
    signatures: usize,
    verified: usize,
    findings: BTreeMap<String, usize>,
}

/// The values of the signatures of `document` that rades verifies.
fn validate(file: &str, document: &Document, totals: &mut Totals) -> Vec<Vec<u8>> {
    let report = document.validate(&Context::new(NOW));
    let mut found = Vec::new();
    for (signature, report) in document.signatures().iter().zip(report.signatures()) {
        nodes(signature, report, &mut found);
    }
    let mut verified = Vec::new();
    for (signature, report) in found {
        let kinds: Vec<_> = report.findings().iter().map(rades::validation::Finding::kind).collect();
        totals.signatures += 1;
        let names: BTreeSet<_> = kinds.iter().map(|kind| name(kind)).collect();
        for name in &names {
            *totals.findings.entry(name.clone()).or_default() += 1;
        }
        let failed: Vec<_> = kinds.iter().filter(|kind| is_unverified(kind)).collect();
        if failed.is_empty() && report.summary().signing_certificate().is_some() {
            totals.verified += 1;
            verified.extend(signature.signature_value().map(<[u8]>::to_vec));
        } else {
            let failed: BTreeSet<_> = failed.iter().map(|kind| name(kind)).collect();
            println!("not verified: {file}: {failed:?}");
        }
    }
    verified
}

/// The file and value of each signature of `list` that DSS verifies.
fn dss_verified(list: &str) -> Vec<(&str, Vec<u8>)> {
    let lines = list.lines().map(|line| line.split('\t').collect::<Vec<_>>());
    let verified = lines.filter(|columns| columns[2] == "true");
    verified
        .map(|columns| (columns[0], Base64::decode_vec(columns[1]).unwrap()))
        .collect()
}

#[test]
#[ignore = "needs a DSS checkout: `just dss-xades`"]
fn each_signature_of_a_dss_checkout_that_dss_verifies_is_verified() {
    let input = std::env::var("RADES_DSS_XADES").expect("RADES_DSS_XADES: the DSS checkout");
    let verdicts = std::env::var("RADES_DSS_VERDICTS").expect("RADES_DSS_VERDICTS: DSS's verdicts");
    let verdicts = std::fs::read_to_string(verdicts).unwrap();
    let corpus = Path::new(&input).join(super::CORPUS);
    let dss = dss_verified(&verdicts);
    let reasons = reasons(REASONS);
    let mut totals = Totals::default();
    let mut rades: Vec<(String, Vec<u8>)> = Vec::new();
    let mut files = BTreeSet::new();
    for (path, bytes) in super::markup_files(&corpus) {
        let file = path.strip_prefix(&corpus).unwrap().to_str().unwrap().to_owned();
        if let Ok(document) = Document::open(&bytes) {
            let verified = validate(&file, &document, &mut totals);
            rades.extend(verified.into_iter().map(|value| (file.clone(), value)));
        }
        files.insert(file);
    }
    let dss: Vec<Verified<'_>> = dss
        .iter()
        .filter(|(file, _)| files.contains(*file))
        .map(|(file, value)| (*file, &value[..]))
        .collect();
    let rades: Vec<Verified<'_>> = rades.iter().map(|(file, value)| (&file[..], &value[..])).collect();
    let unverified = unverified(&dss, &rades);
    for file in &unverified {
        let reason = reasons.get(&file[..]).copied().unwrap_or("NO REASON");
        println!("DSS verifies, rades does not: {file}: {reason}");
    }
    println!("{:5} signatures validated", totals.signatures);
    println!("{:5} signatures rades verifies", totals.verified);
    println!("{:5} signatures DSS verifies", dss.len());
    for (finding, n) in &totals.findings {
        println!("{n:5} signatures with {finding}");
    }
    let mismatches = mismatches(&unverified, &reasons);
    assert!(mismatches.is_empty(), "{mismatches:#?}");
}

#[test]
fn each_signature_dss_verifies_needs_one_rades_verifies() {
    let one: &[u8] = b"one";
    let other: &[u8] = b"other";
    let dss = [("a.xml", one), ("a.xml", one), ("b.xml", other), ("c.xml", one)];
    let rades = [("a.xml", one), ("b.xml", other), ("c.xml", other), ("d.xml", one)];
    let files: Vec<_> = unverified(&dss, &rades).into_iter().collect();
    assert_eq!(files, ["a.xml", "c.xml"]);
}

#[test]
fn a_file_needs_a_reason_and_a_reason_a_file() {
    let reasons = reasons("a.xml\tan attack\nb.xml\ta filter\n");
    let files = |names: &[&str]| names.iter().map(|&name| name.to_owned()).collect();
    assert_eq!(mismatches(&files(&["a.xml", "b.xml"]), &reasons), [""; 0]);
    assert_eq!(
        mismatches(&files(&["a.xml", "c.xml"]), &reasons),
        ["no reason: c.xml", "no longer needed: b.xml"]
    );
}

#[test]
fn the_reasons_name_a_file_once() {
    assert_eq!(reasons(REASONS).len(), REASONS.lines().count());
}
