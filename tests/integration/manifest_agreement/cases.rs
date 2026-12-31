//! rades' verdicts on the cases of `tests/revocation`, against those DSS gives in `just oracles`.

use super::{all_agree, nodes, rades_verdicts, validate, validate_pdf};
use crate::common;

use std::path::Path;
use std::time::Duration;

use der::DateTime;
use rades::ocsp::OcspResponse;
use rades::validation::{Context, SignatureReport, TimeStampReport, ValidationMaterial};

/// The sections rades is to agree on whole.
const SECTIONS: [&str; 5] = [
    "# CRL, B-B",
    "# OCSP, B-B",
    "# Expired signer",
    "# Broken chain, B-B",
    "# A good and a revoked B-T in each other format",
];
/// Those of them that need a best-signature-time from the time stamp, which rades does not judge (#621).
const BEST_SIGNATURE_TIME: [&str; 1] = ["expired-bt"];

/// What rades finds of a case with the root of the cases as its anchor.
fn judged(entry: &[&str]) -> (Vec<SignatureReport>, Vec<TimeStampReport>) {
    let mut material = ValidationMaterial::new();
    // XAdES signatures carry only the certificate of the signer.
    material.add_certificate(common::revocation::certificate("ca"));
    for data in entry[2].split(',').filter(|data| *data != "-") {
        let path = format!("revocation/{data}");
        if Path::new(data).extension() == Some("ocsp".as_ref()) {
            material.add_ocsp_response(OcspResponse::from_der(&common::read(&path)).unwrap());
        } else {
            material.add_crl(common::crl(&path));
        }
    }
    let time: DateTime = entry[3].parse().unwrap();
    let anchors = [common::revocation::certificate("root")];
    let context = Context::new(Duration::from_secs(time.unix_duration().as_secs()));
    let context = context.trust_anchors(&anchors).material(&material);
    let signature = common::read(&format!("revocation/{}", entry[1]));
    match Path::new(entry[1]).extension().unwrap().to_str().unwrap() {
        "pdf" => validate_pdf(&signature, None, &context),
        extension => validate(extension, &signature, &[], &context),
    }
}

/// Whether rades agrees with the long-term verdict of a case and with those of its time stamps.
fn agrees(cases: &str, entry: &[&str]) -> bool {
    let (signatures, _) = judged(entry);
    let nodes: Vec<_> = signatures.iter().flat_map(nodes).collect();
    let expected = rades_verdicts(cases, entry[0]).unwrap_or_else(|| vec![entry[4]]);
    let tokens = entry[6].split(',').filter(|token| *token != "-").collect();
    let stamps = nodes.iter().flat_map(|node| node.signature_time_stamps());
    all_agree(expected, nodes.iter().map(|node| node.verdict()).collect())
        && all_agree(tokens, stamps.map(TimeStampReport::verdict).collect())
}

#[test]
fn rades_agrees_with_dss_on_the_cases_of_revocation() {
    let cases = String::from_utf8(common::read("revocation/cases.tsv")).unwrap();
    let mut judged = 0;
    let mut mismatches = Vec::new();
    let mut section = "";
    for line in cases.lines().filter(|line| !line.is_empty()) {
        if line.starts_with("# ") {
            section = line;
        }
        if line.starts_with('#') || !SECTIONS.contains(&section) {
            continue;
        }
        let entry: Vec<_> = line.split_whitespace().collect();
        judged += 1;
        // One that agrees no longer needs to be left out.
        if agrees(&cases, &entry) == BEST_SIGNATURE_TIME.contains(&entry[0]) {
            mismatches.push(line);
        }
    }
    assert!(judged > BEST_SIGNATURE_TIME.len());
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
}
