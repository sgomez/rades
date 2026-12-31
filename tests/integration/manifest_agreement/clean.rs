//! A signature or time stamp that passes has no finding, unless it only informs of a fault in it.

use super::{contents, context, manifests, nodes, password, rades_verdicts, validate, validate_pdf};

use std::path::Path;

use rades::validation::{FindingKind, Indication};

fn only_informs(kind: &FindingKind) -> bool {
    matches!(
        kind,
        FindingKind::IssuerSerialMismatch
            | FindingKind::KeyIdentifierMismatch
            | FindingKind::NoSigningCertificateReference
            | FindingKind::SeveralSigningCertificateReferences
            | FindingKind::TsaNameMismatch
    )
}

#[test]
fn a_correct_signature_that_passes_has_no_finding() {
    let mut unexplained = Vec::new();
    for path in manifests() {
        let dir = path.parent().unwrap();
        let manifest = std::fs::read_to_string(&path).unwrap();
        let lines = manifest.lines().filter(|l| !l.is_empty() && !l.starts_with('#'));
        for line in lines {
            let entry: Vec<_> = line.split_whitespace().collect();
            let extension = Path::new(entry[0]).extension().unwrap().to_str().unwrap();
            if rades_verdicts(&manifest, entry[0]).is_some() {
                continue;
            }
            let signature = std::fs::read(dir.join(entry[0])).unwrap();
            let contents = contents(dir, entry.get(3));
            let (signatures, document) = match extension {
                "pdf" => validate_pdf(&signature, password(&manifest, entry[0]), &context()),
                _ => validate(extension, &signature, &contents, &context()),
            };
            let document = document.iter().map(|stamp| (stamp.verdict(), stamp.findings()));
            let document: Vec<_> = document.collect();
            let mut reports = document;
            for node in signatures.iter().flat_map(nodes) {
                let stamps = node.content_time_stamps().iter();
                let stamps = stamps.chain(node.signature_time_stamps());
                let stamps = stamps.map(|stamp| (stamp.verdict(), stamp.findings()));
                reports.extend(stamps.chain([(node.verdict(), node.findings())]));
            }
            let passed = reports.iter().filter(|(v, _)| v.indication() == Indication::TotalPassed);
            let faulty = passed.filter(|(_, findings)| !findings.iter().all(|f| only_informs(f.kind())));
            for (_, findings) in faulty {
                unexplained.push(format!("{}: {findings:?}", entry[0]));
            }
        }
    }
    assert!(unexplained.is_empty(), "{}", unexplained.join("\n"));
}
