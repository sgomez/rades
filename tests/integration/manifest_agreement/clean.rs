//! A XAdES signature or time stamp with no failure has no finding at all but the missing chain.

use super::{contents, manifests, nodes, rades_verdicts, validate};

use std::path::Path;

use rades::validation::{Finding, FindingKind, SubIndication, TimeStampReport};

fn fails(findings: &[Finding]) -> bool {
    let subs = findings.iter().filter_map(|f| f.kind().sub_indication());
    subs.into_iter().any(|sub| sub != SubIndication::NoCertificateChainFound)
}

fn only_lacks_its_chain(findings: &[Finding]) -> bool {
    matches!(findings, [only] if *only.kind() == FindingKind::NoCertificateChainFound)
}

#[test]
fn every_xades_signature_that_passes_only_lacks_its_chain() {
    let mut unexplained = Vec::new();
    for path in manifests() {
        let dir = path.parent().unwrap();
        let manifest = std::fs::read_to_string(&path).unwrap();
        let lines = manifest.lines().filter(|l| !l.is_empty() && !l.starts_with('#'));
        for line in lines {
            let entry: Vec<_> = line.split_whitespace().collect();
            let extension = Path::new(entry[0]).extension().unwrap().to_str().unwrap();
            let xades = extension == "xml" || entry[2].starts_with("XAdES");
            if !xades || rades_verdicts(&manifest, entry[0]).is_some() {
                continue;
            }
            let signature = std::fs::read(dir.join(entry[0])).unwrap();
            let (signatures, _) = validate(extension, &signature, &contents(dir, entry.get(3)));
            for node in signatures.iter().flat_map(nodes) {
                let stamps = node.content_time_stamps().iter();
                let stamps = stamps.chain(node.signature_time_stamps());
                let reports = stamps.map(TimeStampReport::findings).chain([node.findings()]);
                for findings in reports.filter(|f| !fails(f) && !only_lacks_its_chain(f)) {
                    unexplained.push(format!("{}: {findings:?}", entry[0]));
                }
            }
        }
    }
    assert!(unexplained.is_empty(), "{}", unexplained.join("\n"));
}
