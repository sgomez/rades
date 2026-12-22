//! Looks at what each revision of the PDFs of a DSS checkout changed, never committing them.
//!
//! `just dss-revisions <DSS checkout>` takes the PDFs that `just dss-cms` lists and prints the
//! totals and each finding about changes. Each one needs a line in `dss_revisions/reasons.tsv`,
//! `file finding reason`, and each line a finding.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::cades_validate::NOW;
use crate::dss_cms::{LISTS, open};

use rades::pades::{Change, PdfError, Revision};
use rades::validation::{Context, FindingKind};

const REASONS: &str = include_str!("dss_revisions/reasons.tsv");

/// A file, as `module/name`, and one of its findings.
type Found = (String, String);

/// The kind of a change, without the names of the fields.
fn kind(change: &Change) -> String {
    match change {
        Change::Unrecognized { path } => format!("Unrecognized {}", path.join("/")),
        change => {
            let written = format!("{change:?}");
            let name = written.split(' ').next().unwrap_or_default();
            name.to_owned()
        }
    }
}

/// What the list calls a revision with this error.
fn not_analysed(error: &PdfError) -> String {
    format!("not analysed: {error}")
}

/// What the list calls a finding; `None` if it is not about changes.
fn told(revisions: &[Revision], finding: &FindingKind) -> Option<String> {
    match finding {
        FindingKind::ChangeNotAllowed { change, rule, .. } => {
            Some(format!("{} ({rule:?})", kind(change)))
        }
        FindingKind::RevisionNotAnalysed { revision } => {
            let error = revisions[*revision].changes().err();
            Some(error.map_or("not told from what was signed".to_owned(), not_analysed))
        }
        FindingKind::LockUnreadable { error } => Some(format!("lock not read: {error}")),
        _ => None,
    }
}

fn reasons(list: &str) -> BTreeMap<Found, &str> {
    let lines = list.lines().map(|line| {
        let columns: Vec<_> = line.split('\t').collect();
        let [file, finding, reason] = columns[..] else {
            panic!("not `file finding reason`: {line}")
        };
        assert!(!reason.trim().is_empty(), "no reason: {line}");
        ((file.to_owned(), finding.to_owned()), reason)
    });
    lines.collect()
}

/// The findings with no reason and the reasons with no finding.
fn mismatches(found: &BTreeSet<Found>, reasons: &BTreeMap<Found, &str>) -> Vec<String> {
    let unexplained = found.iter().filter(|found| !reasons.contains_key(*found));
    let unexplained = unexplained.map(|(file, finding)| format!("no reason: {file}: {finding}"));
    let unneeded = reasons.keys().filter(|reason| !found.contains(*reason));
    let unneeded = unneeded.map(|(file, finding)| format!("no longer needed: {file}: {finding}"));
    unexplained.chain(unneeded).collect()
}

#[test]
#[ignore = "needs a DSS checkout: `just dss-revisions`"]
fn each_finding_about_changes_in_a_dss_checkout_has_a_reason() {
    let input = std::env::var("RADES_DSS_REVISIONS").expect("RADES_DSS_REVISIONS: the checkout");
    let reasons = reasons(REASONS);
    let mut found = BTreeSet::new();
    let mut totals: BTreeMap<&str, usize> = BTreeMap::new();
    let mut count = |what, n| *totals.entry(what).or_default() += n;
    for (module, list) in LISTS {
        let root = Path::new(&input).join(module).join("src/test/resources");
        for line in list.lines() {
            let name = line.strip_prefix('!').unwrap_or(line);
            if Path::new(name).extension() != Some("pdf".as_ref()) {
                continue;
            }
            count("PDFs", 1);
            let file = format!("{module}/{name}");
            let bytes = std::fs::read(root.join(name)).unwrap_or_else(|e| panic!("{file}: {e}"));
            let document = match open(&bytes) {
                Ok(document) => document,
                Err(error) => {
                    assert_ne!(name, line, "not opened: {file}: {error}");
                    println!("not opened: {file}: {error}");
                    count("PDFs not opened", 1);
                    continue;
                }
            };
            let revisions = document.revisions_after_signing();
            count("PDFs with revisions after signing", usize::from(!revisions.is_empty()));
            count("revisions after signing", revisions.len());
            for (at, revision) in revisions.iter().enumerate() {
                match revision.changes() {
                    Ok(changes) => count("changes", changes.len()),
                    Err(error) => {
                        println!("not analysed: {file}, revision {at}: {error}");
                        count("revisions not analysed", 1);
                        found.insert((file.clone(), not_analysed(error)));
                    }
                }
            }
            let report = document.validate(&Context::new(NOW));
            let signatures = report.signatures().iter().map(|(_, node)| node.findings());
            let stamps = report.document_time_stamps().iter();
            let nodes: Vec<_> = signatures.chain(stamps.map(|(_, stamp)| stamp.findings())).collect();
            count("signatures and time stamps", nodes.len());
            // The signatures that each finding is on.
            let mut of_file: BTreeMap<String, usize> = BTreeMap::new();
            for findings in nodes {
                let told: Vec<_> = findings.iter().filter_map(|f| told(&revisions, f.kind())).collect();
                count("signatures and time stamps with findings about changes", usize::from(!told.is_empty()));
                count("findings about changes", told.len());
                for finding in told.into_iter().collect::<BTreeSet<_>>() {
                    *of_file.entry(finding).or_default() += 1;
                }
            }
            for (finding, signatures) in of_file {
                let key = (file.clone(), finding);
                let reason = reasons.get(&key).copied().unwrap_or("NO REASON");
                println!("{file}: {} on {signatures}: {reason}", key.1);
                found.insert(key);
            }
        }
    }
    for (what, n) in &totals {
        println!("{n:5} {what}");
    }
    let mismatches = mismatches(&found, &reasons);
    assert!(mismatches.is_empty(), "{mismatches:#?}");
}

#[test]
fn a_finding_needs_a_reason_and_a_reason_a_finding() {
    let both = reasons("a.pdf\tPageAdded (General)\tan attack\nb.pdf\tFieldFilled (Lock)\ta lock\n");
    let found = |files: &[(&str, &str)]| {
        let files = files.iter().map(|(file, finding)| ((*file).to_owned(), (*finding).to_owned()));
        files.collect::<BTreeSet<_>>()
    };
    let (one, other) = (("a.pdf", "PageAdded (General)"), ("b.pdf", "FieldFilled (Lock)"));
    assert_eq!(mismatches(&found(&[one, other]), &both), [""; 0]);
    assert_eq!(
        mismatches(&found(&[one, ("b.pdf", "FieldFilled (General)")]), &both),
        [
            "no reason: b.pdf: FieldFilled (General)",
            "no longer needed: b.pdf: FieldFilled (Lock)",
        ]
    );
}

#[test]
fn the_reasons_name_listed_files_once() {
    let listed = LISTS.iter().flat_map(|(module, list)| {
        let names = list.lines().map(|line| line.strip_prefix('!').unwrap_or(line));
        names.map(move |name| format!("{module}/{name}"))
    });
    let listed: BTreeSet<_> = listed.collect();
    let reasons = reasons(REASONS);
    assert_eq!(reasons.len(), REASONS.lines().count());
    for (file, _) in reasons.keys() {
        assert!(listed.contains(file), "{file}");
    }
}
