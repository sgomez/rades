//! Runs the path validation cases of NIST's PKITS, never committing its data.
//!
//! `just pkits <dir>` downloads it into `dir` and runs each signed message of the suite with the
//! certificates and CRLs it carries, under the default inputs of RFC 5280. `pkits/cases.txt` says
//! what each one has to give, or why it is excluded.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::time::Duration;

use base64ct::{Base64, Encoding};
use der::asn1::AnyRef;
use der::{Decode, Reader, SliceReader, Tag, Tagged};
use rades::validation::{Context, FindingKind, Indication, ValidationMaterial};
use rades::{Certificate, Crl, cades};

const CASES: &str = include_str!("pkits/cases.txt");
/// The signed messages of the suite.
const FILES: usize = 224;
/// 2020-01-01, within the validity of the suite and of the algorithms it uses.
const NOW: Duration = Duration::from_secs(1_577_836_800);

#[derive(Clone, Copy)]
enum Expected<'a> {
    Passes,
    /// With a cause of this name: that of the finding, or of the rule of a path fault.
    Rejected(&'a str),
    Excluded(&'a str),
}

fn cases() -> HashMap<&'static str, Expected<'static>> {
    let mut cases = HashMap::new();
    let mut section = Expected::Passes;
    for line in CASES.lines().filter(|l| !l.is_empty() && !l.starts_with('#')) {
        if line == "passes" {
            section = Expected::Passes;
        } else if let Some(cause) = line.strip_prefix("rejected ") {
            section = Expected::Rejected(cause);
        } else if let Some(reason) = line.strip_prefix("excluded ") {
            section = Expected::Excluded(reason);
        } else {
            assert!(cases.insert(line, section).is_none(), "{line} twice");
        }
    }
    cases
}

/// The elements one after another in `bytes`.
fn elements(bytes: &[u8]) -> Vec<(Tag, &[u8], &[u8])> {
    let mut reader = SliceReader::new(bytes).expect("DER");
    let mut found = Vec::new();
    while !reader.is_finished() {
        let whole = reader.tlv_bytes().expect("DER");
        let element = AnyRef::from_der(whole).expect("DER");
        found.push((element.tag(), element.value(), whole));
    }
    found
}

/// The certificates and CRLs of a `SignedData`; one rades cannot read is not given.
fn material(signed_data: &[u8]) -> ValidationMaterial {
    let content_info = elements(elements(signed_data)[0].1);
    let fields = elements(elements(content_info[1].1)[0].1);
    let mut material = ValidationMaterial::new();
    for (tag, value, _) in fields {
        let Tag::ContextSpecific { number, .. } = tag else {
            continue;
        };
        for (_, _, der) in elements(value) {
            if number.value() == 0 {
                if let Ok(certificate) = Certificate::from_der(der) {
                    material.add_certificate(certificate);
                }
            } else if let Ok(crl) = Crl::from_der(der) {
                material.add_crl(crl);
            }
        }
    }
    material
}

/// The signed content and the signature of an S/MIME `multipart/signed` message.
fn message(text: &str) -> (String, Vec<u8>) {
    let text = text.replace('\r', "");
    let (_, rest) = text.split_once("boundary=\"").expect("a boundary");
    let boundary = format!("\n--{}", rest.split('"').next().expect("a boundary"));
    let parts: Vec<_> = text.split(&boundary).collect();
    let content = parts[1].trim_start_matches('\n').replace('\n', "\r\n");
    let (_, base64) = parts[2].split_once("\n\n").expect("a body");
    let base64: String = base64.split_whitespace().collect();
    (content, Base64::decode_vec(&base64).expect("base64"))
}

/// The names of the causes against the signature of a message, or why it is not decoded.
fn causes(text: &str, anchors: &[Certificate]) -> Result<Vec<String>, String> {
    let (content, signature) = message(text);
    let decoded = cades::decode(&signature).map_err(|error| error.to_string())?;
    let material = material(&signature);
    let validation = Context::new(NOW)
        .detached_content(content.as_bytes())
        .trust_anchors(anchors)
        .material(&material);
    let report = decoded.validate(&validation);
    let [signer] = report.signatures() else {
        return Err("not one signer".to_owned());
    };
    let verdict = signer.verdict();
    if verdict.indication() == Indication::TotalPassed {
        return Ok(Vec::new());
    }
    let name = |kind: &FindingKind| {
        let debug = match kind {
            FindingKind::PathFault { rule, .. } => format!("{rule:?}"),
            other => format!("{other:?}"),
        };
        debug.split([' ', '{']).next().unwrap_or_default().to_owned()
    };
    Ok(verdict.causes().iter().map(|f| name(f.kind())).collect())
}

#[test]
#[ignore = "needs PKITS: `just pkits`"]
fn the_cases_of_pkits_give_what_it_expects() {
    let input = std::env::var("RADES_PKITS").expect("RADES_PKITS: PKITS unzipped");
    let input = Path::new(&input);
    let read = |path: &Path| {
        std::fs::read(path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
    };
    let anchor = read(&input.join("certs/TrustAnchorRootCertificate.crt"));
    let anchors = [Certificate::from_der(&anchor).expect("the trust anchor")];
    let mut files: Vec<_> = std::fs::read_dir(input.join("smime"))
        .expect("smime")
        .map(|entry| entry.expect("smime").path())
        .collect();
    files.sort();
    assert_eq!(files.len(), FILES, "not the suite");

    let mut cases = cases();
    let (mut passed, mut rejected) = (0, 0);
    let mut excluded: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    let mut failures = Vec::new();
    for path in files {
        let stem = path.file_stem().and_then(|s| s.to_str()).expect("a name");
        let name = stem.strip_prefix("Signed").unwrap_or(stem);
        let text = String::from_utf8(read(&path)).expect("a text message");
        let got = causes(&text, &anchors);
        let expected = cases.remove(name);
        let expected = expected.or(name.starts_with("Valid").then_some(Expected::Passes));
        let is_valid = got.as_ref().is_ok_and(Vec::is_empty);
        match expected {
            Some(Expected::Passes) if is_valid => passed += 1,
            Some(Expected::Rejected(cause))
                if got.as_ref().is_ok_and(|g| g.iter().any(|c| c == cause)) =>
            {
                rejected += 1;
            }
            // One that gives what PKITS expects is no longer to be excluded.
            Some(Expected::Excluded(reason)) if is_valid == name.starts_with("Invalid") => {
                excluded.entry(reason).or_default().push(name.to_owned());
            }
            _ => failures.push(format!("{name}: {got:?}")),
        }
    }
    failures.extend(cases.keys().map(|name| format!("{name}: no such case")));

    for (reason, names) in &excluded {
        println!("excluded {}, {reason}: {}", names.len(), names.join(", "));
    }
    let left_out: usize = excluded.values().map(Vec::len).sum();
    println!(
        "{FILES} cases: {passed} passed, {rejected} rejected, {left_out} excluded, {} failed",
        failures.len()
    );
    assert!(failures.is_empty(), "{failures:#?}");
}
