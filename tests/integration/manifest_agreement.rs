//! rades' findings on every line of the manifests, against the verdict DSS gives in `just oracles`.

mod changes;
mod clean;

use crate::common;

use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::Duration;

use rades::Certificate;
use rades::asic::Container;
use rades::cades;
use rades::jades::{Jws, Reference};
use rades::pades::Document;
use rades::xades;
use rades::validation::{
    CertificateChain, Context, FileReport, Finding, FindingKind, SignatureReport, TimeStampReport, ValidationMaterial,
};

/// 2026-12-31T00:00:00Z: RSA under 3000 bits is a weak algorithm from the next day.
const NOW: Duration = Duration::from_secs(1_798_675_200);
/// Its manifest has veraPDF's verdicts.
const NOT_SIGNATURES: &str = "pdfa";

/// The verdict of a `#rades-verdict` line for an algorithm DSS verifies and rades does not.
const UNSUPPORTED_ALGORITHM: &str = "UNSUPPORTED_ALGORITHM";

/// What DSS trusts, and the certificates of the test PKI that a signature may lack.
struct Trust {
    anchors: [Certificate; 1],
    material: ValidationMaterial,
}

static TRUST: LazyLock<Trust> = LazyLock::new(|| {
    let mut material = ValidationMaterial::new();
    for ca in ["intermediate", "intermediate-ed25519"] {
        material.add_certificate(common::certificate(ca));
    }
    Trust {
        anchors: [common::certificate("root")],
        material,
    }
});

fn context<'a>() -> Context<'a> {
    let context = Context::new(NOW).trust_anchors(&TRUST.anchors);
    context.material(&TRUST.material)
}

/// The report and its countersignatures, all of which the manifests count as signatures.
fn nodes(report: &SignatureReport) -> Vec<&SignatureReport> {
    let children = report.countersignatures().iter().flat_map(nodes);
    std::iter::once(report).chain(children).collect()
}

/// Whether the findings of a signature or a time stamp are what DSS says of it.
fn agrees(verdict: &str, findings: &[Finding]) -> bool {
    let kinds = || findings.iter().map(Finding::kind);
    let mut failures = kinds().filter_map(FindingKind::sub_indication);
    let unverified = || kinds().any(|k| matches!(k, FindingKind::UnsupportedAlgorithm { .. }));
    if verdict == UNSUPPORTED_ALGORITHM {
        return unverified();
    }
    match verdict.split_once(':') {
        Some((_, expected)) => failures.any(|sub| sub.to_string() == expected),
        None if ["TOTAL_PASSED", "PASSED"].contains(&verdict) => failures.next().is_none() && !unverified(),
        None => failures.next().is_some(),
    }
}

/// Whether each verdict takes the findings of a distinct signature or time stamp, those with a
/// sub-indication first.
fn all_agree(mut verdicts: Vec<&str>, mut reports: Vec<&[Finding]>) -> bool {
    verdicts.sort_by_key(|verdict| !verdict.contains(':'));
    verdicts.len() == reports.len()
        && verdicts.into_iter().all(|verdict| {
            let found = reports.iter().position(|report| agrees(verdict, report));
            found.map(|at| reports.remove(at)).is_some()
        })
}

/// The verdicts a `prefix` line gives of the time stamps of that type, `None` without any.
fn stamp_verdicts<'a>(
    manifest: &'a str,
    prefix: &str,
    file: &str,
    stamp_type: &str,
) -> Option<Vec<&'a str>> {
    let verdicts: Vec<_> = manifest
        .lines()
        .filter_map(|line| line.strip_prefix(prefix))
        .map(|line| line.split_whitespace().collect::<Vec<_>>())
        .filter(|entry| entry[..2] == [file, stamp_type])
        .map(|entry| entry[2])
        .collect();
    (!verdicts.is_empty()).then_some(verdicts)
}

/// Whether rades agrees with the time-stamp lines of the file, if it has any; a `#rades-time-stamp`
/// line takes the place of DSS's where rades differs on purpose: file, type, verdict, reason.
fn time_stamps_agree(
    manifest: &str,
    file: &str,
    nodes: &[&SignatureReport],
    document: &[TimeStampReport],
) -> bool {
    [
        // Those of XAdES are of two types, which rades reports together.
        &[
            "CONTENT_TIMESTAMP",
            "ALL_DATA_OBJECTS_TIMESTAMP",
            "INDIVIDUAL_DATA_OBJECTS_TIMESTAMP",
        ][..],
        &["SIGNATURE_TIMESTAMP"],
        &["DOCUMENT_TIMESTAMP"],
        &["CONTAINER_TIMESTAMP"],
    ]
        .into_iter()
        .all(|stamp_types| {
            let lines = stamp_types.iter().filter_map(|stamp_type| {
                let line = |prefix| stamp_verdicts(manifest, prefix, file, stamp_type);
                line("#rades-time-stamp ").or_else(|| line("#dss-time-stamp "))
            });
            let verdicts: Vec<_> = lines.collect();
            if verdicts.is_empty() {
                return true;
            }
            let verdicts = verdicts.concat();
            let stamps: Vec<_> = match stamp_types[0] {
                "DOCUMENT_TIMESTAMP" | "CONTAINER_TIMESTAMP" => document.iter().collect(),
                "CONTENT_TIMESTAMP" => nodes.iter().flat_map(|n| n.content_time_stamps()).collect(),
                _ => nodes.iter().flat_map(|n| n.signature_time_stamps()).collect(),
            };
            let findings = stamps.into_iter().map(TimeStampReport::findings);
            all_agree(verdicts, findings.collect())
        })
}

/// The verdicts of the `#rades-verdict` line of `file`, where rades differs from DSS on purpose: file,
/// verdict of each signature, reason.
fn rades_verdicts<'a>(manifest: &'a str, file: &str) -> Option<Vec<&'a str>> {
    let lines = manifest.lines().filter_map(|l| l.strip_prefix("#rades-verdict "));
    let mut entries = lines.map(|line| line.split_whitespace());
    entries.find_map(|mut entry| {
        let of_file = entry.next() == Some(file);
        of_file.then(|| entry.next().unwrap().split(',').collect())
    })
}

/// The verdict of each signature of a line: as many as its `#dss-signatures` line counts or, one
/// verdict standing for all, as it has levels.
fn verdicts<'a>(manifest: &'a str, entry: &[&'a str]) -> Vec<&'a str> {
    let [file, column, levels] = entry[..3] else {
        panic!("not a signature: {entry:?}")
    };
    if let Some(verdicts) = rades_verdicts(manifest, file) {
        return verdicts;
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
        .filter(|path| path.is_dir() && !path.ends_with(NOT_SIGNATURES))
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

/// The roots of the signer trees of a file and its document or container time stamps.
type Reports = (Vec<SignatureReport>, Vec<TimeStampReport>);

/// The password of the `#password` line of `file`.
fn password<'a>(manifest: &'a str, file: &str) -> Option<&'a str> {
    let lines = manifest.lines().filter_map(|l| l.strip_prefix("#password "));
    lines
        .filter_map(|line| line.split_once(' '))
        .find_map(|(named, password)| (named == file).then_some(password))
}

fn validate_pdf(pdf: &[u8], password: Option<&str>) -> Reports {
    let document = match password {
        Some(password) => Document::open_with_password(pdf, password),
        None => Document::open(pdf),
    };
    let report = document.unwrap().validate(&context());
    let signatures = report.signatures().iter().map(|(_, report)| report.clone());
    let stamps = report.document_time_stamps().iter();
    let stamps = stamps.map(|(_, report)| report.clone());
    (signatures.collect(), stamps.collect())
}

/// The reports of a CMS, JWS, XML or container file.
fn validate(extension: &str, signature: &[u8], contents: &[(&str, Vec<u8>)]) -> Reports {
    let references: Vec<_> = contents
        .iter()
        .map(|(name, bytes)| Reference::new(name, bytes))
        .collect();
    let mut context = context().detached_references(&references);
    if let [(_, only)] = contents {
        context = context.detached_content(only);
    }
    let report = match extension {
        "p7m" | "p7s" => cades::decode(signature).unwrap().validate(&context),
        "json" | "jws" => Jws::open(signature).unwrap().validate(&context),
        "xml" => xades::Document::open(signature).unwrap().validate(&context),
        "asics" | "asice" => return validate_container(signature, &context),
        _ => panic!("unknown format: {extension}"),
    };
    (report.signatures().to_vec(), Vec::new())
}

fn validate_container(bytes: &[u8], context: &Context<'_>) -> Reports {
    let report = Container::open(bytes).unwrap().validate(context).unwrap();
    let (mut signatures, mut stamps) = (Vec::new(), Vec::new());
    for file in report.files() {
        match file.report() {
            FileReport::Cades(report) | FileReport::Xades(report) => {
                signatures.extend_from_slice(report.signatures());
            }
            FileReport::TimeStamp(report) => stamps.push(report.clone()),
            other => panic!("unexpected in a manifest: {other:?}"),
        }
    }
    (signatures, stamps)
}

/// Whether it has a chain, or a certificate of its own that the root did not issue, or none.
fn is_chained(certificate: Option<&Certificate>, chain: Option<&CertificateChain>, findings: &[Finding]) -> bool {
    let unchained = findings.iter().any(|f| *f.kind() == FindingKind::NoCertificateChainFound);
    let issued = certificate.is_some_and(|c| c.issuer().starts_with("CN=rades test intermediate CA"));
    chain.is_some() == issued && unchained != issued
}

fn all_chained(nodes: &[&SignatureReport], document: &[TimeStampReport]) -> bool {
    let of_signature = |n: &&SignatureReport| {
        is_chained(n.summary().signing_certificate(), n.chain(), n.findings())
    };
    let stamps = nodes.iter().flat_map(|n| n.content_time_stamps().iter().chain(n.signature_time_stamps()));
    let mut stamps = stamps.chain(document);
    nodes.iter().all(of_signature)
        && stamps.all(|s| is_chained(s.tsa_certificate(), s.chain(), s.findings()))
}

#[test]
fn rades_agrees_with_dss_on_every_line() {
    let mut mismatches = Vec::new();
    let mut directories = Vec::new();
    for path in manifests() {
        let dir = path.parent().unwrap();
        let manifest = std::fs::read_to_string(&path).unwrap();
        let lines = manifest.lines().filter(|l| !l.is_empty() && !l.starts_with('#'));
        for line in lines {
            let entry: Vec<_> = line.split_whitespace().collect();
            let extension = Path::new(entry[0]).extension().unwrap().to_str().unwrap();
            let signature = std::fs::read(dir.join(entry[0])).unwrap();
            let (signatures, document) = match extension {
                "pdf" => validate_pdf(&signature, password(&manifest, entry[0])),
                _ => validate(extension, &signature, &contents(dir, entry.get(3))),
            };
            let nodes: Vec<_> = signatures.iter().flat_map(nodes).collect();
            let findings = nodes.iter().map(|node| node.findings()).collect();
            if !all_agree(verdicts(&manifest, &entry), findings)
                || !time_stamps_agree(&manifest, entry[0], &nodes, &document)
                || !all_chained(&nodes, &document)
            {
                mismatches.push(format!("{}: {line}\n{signatures:?}\n{document:?}", dir.display()));
            }
            directories.push(dir.file_name().unwrap().to_owned());
        }
    }
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
    directories.dedup();
    let expected = [
        "asic",
        "autofirma",
        "cades",
        "dss",
        "jades",
        "pades",
        "pades-copies",
        "pki",
        "xades",
    ];
    assert_eq!(directories, expected);
}

#[test]
fn dss_judges_the_manifests_at_the_same_time() {
    let oracle = std::fs::read_to_string(common::path("../oracles/dss/Dss.java")).unwrap();
    let constant = "VALIDATION_TIME = Instant.ofEpochSecond(";
    let (_, seconds) = oracle.split_once(constant).unwrap();
    let seconds = seconds.split_once("L)").unwrap().0.replace('_', "");
    assert_eq!(seconds.parse(), Ok(NOW.as_secs()));
}

/// The findings of `cades/bb-attached-rsa-sha256.p7m`, after changing it.
fn findings(change: impl FnOnce(Vec<u8>) -> Vec<u8>) -> Vec<Finding> {
    let signature = change(common::read("cades/bb-attached-rsa-sha256.p7m"));
    let report = cades::decode(&signature).unwrap().validate(&context());
    report.signatures()[0].findings().to_vec()
}

#[test]
fn an_unsupported_algorithm_agrees_with_no_verdict() {
    let sha256_with_rsa = b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b";
    let unknown = b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x7f";
    let unsupported = findings(|signature| {
        let at = signature.windows(9).rposition(|w| w == sha256_with_rsa);
        let at = at.unwrap();
        [&signature[..at], unknown, &signature[at + 9..]].concat()
    });
    assert!(
        unsupported
            .iter()
            .any(|f| matches!(f.kind(), FindingKind::UnsupportedAlgorithm { .. }))
    );
    for verdict in ["TOTAL_PASSED", "TOTAL_FAILED", "INDETERMINATE"] {
        assert!(!agrees(verdict, &unsupported), "{verdict}");
    }
}

#[test]
fn a_verdict_agrees_only_with_its_own_findings() {
    let intact = findings(|signature| signature);
    let tampered = findings(|signature| {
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

#[test]
fn the_time_stamp_lines_say_what_is_found_of_each_time_stamp() {
    let foreign = common::read("cades/bt-detached-rsa-sha256-foreign.p7m");
    let content = common::read("cades/content.txt");
    let detached = context().detached_content(&content);
    let report = cades::decode(&foreign).unwrap().validate(&detached);
    let agree = |manifest: &str| time_stamps_agree(manifest, "f", &[&report.signatures()[0]], &[]);
    let dss = "#dss-time-stamp f SIGNATURE_TIMESTAMP";
    assert!(agree(&format!("{dss} FAILED:HASH_FAILURE")));
    assert!(agree(&format!("{dss} FAILED")));
    assert!(!agree(&format!("{dss} PASSED")));
    assert!(!agree(&format!("{dss} FAILED:SIG_CRYPTO_FAILURE")));
    assert!(!agree(&format!("{dss} FAILED\n{dss} FAILED")));
    assert!(!agree("#dss-time-stamp f CONTENT_TIMESTAMP FAILED"));
    let exception = "#rades-time-stamp f SIGNATURE_TIMESTAMP FAILED:HASH_FAILURE a reason";
    assert!(agree(&format!("{dss} PASSED\n{exception}")));
}
