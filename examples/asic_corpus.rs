//! Opens every distinct ZIP under DSS's ASiC test resources with `Container::open`, decodes its
//! signature files and rewrites it: `cargo run --release --example asic_corpus <dss checkout>`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use rades::asic::{Container, Deviation, SignatureKind};
use rades::{Error, ObjectIdentifier};
use sha2::Digest as _;

const MODULES: [&str; 3] = ["dss-asic-cades", "dss-asic-xades", "dss-asic-common"];
const TST_INFO: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.1.4");

fn files(dir: &Path, found: &mut BTreeSet<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files(&path, found);
        } else {
            found.insert(path);
        }
    }
}

fn is_zip(bytes: &[u8]) -> bool {
    let tail = &bytes[bytes.len().saturating_sub(22 + 0xFFFF)..];
    bytes.starts_with(b"PK\x03\x04") || tail.windows(4).any(|w| w == b"PK\x05\x06")
}

#[allow(
    clippy::case_sensitive_file_extension_comparisons,
    reason = "lowercased"
)]
fn scope(names: Option<&[String]>) -> &'static str {
    let Some(names) = names else {
        return "out: not a sound zip";
    };
    let lower: Vec<String> = names.iter().map(|n| n.to_lowercase()).collect();
    let signed = lower.iter().any(|n| {
        n.starts_with("meta-inf/")
            && (n.ends_with(".p7s") && n.contains("signature")
                || n.ends_with(".xml") && n.contains("signatures")
                || n.ends_with(".tst") && n.contains("timestamp"))
    });
    if lower.iter().any(|n| n.contains("evidencerecord")) {
        "out: evidence record"
    } else if lower.iter().any(|n| n.contains("asicarchivemanifest")) {
        "out: ASiCArchiveManifest"
    } else if signed {
        "in scope"
    } else {
        "out: not signed ASiC"
    }
}

fn kind(deviation: &Deviation) -> String {
    let debug = format!("{deviation:?}");
    debug
        .split([' ', '{'])
        .next()
        .unwrap_or_default()
        .to_owned()
}

fn decode(kind: SignatureKind, file: &rades::asic::SignatureFile<'_>) -> Result<String, Error> {
    Ok(match kind {
        SignatureKind::Cades => {
            let signature = file.cades()?;
            let stamped = signature
                .signers()
                .iter()
                .any(|s| !s.signature_time_stamps().is_empty());
            format!(
                "CAdES {} signer(s){}",
                signature.signers().len(),
                if stamped { ", time-stamped" } else { "" }
            )
        }
        SignatureKind::Xades => format!("XAdES {} signature(s)", file.xades()?.signatures().len()),
        SignatureKind::TimeStamp => {
            let token = rades::cades::decode(file.bytes())?;
            if token.content_type() != TST_INFO {
                return Err(Error::MalformedSignature("not a tstinfo".into()));
            }
            "time stamp".into()
        }
        SignatureKind::AsicManifest => "ASiCManifest (listed, not decoded)".into(),
        _ => "other".into(),
    })
}

/// Why the rewrite is not faithful, if it is not.
fn rewrite(bytes: &[u8], container: &Container) -> Result<(), String> {
    let rewritten = container.to_bytes().map_err(|e| format!("to_bytes: {e}"))?;
    let before = rades::trial::zip_locals(bytes).map_err(|e| e.to_string())?;
    let after = rades::trial::zip_locals(&rewritten).map_err(|e| format!("re-read: {e}"))?;
    let kept = |entries: &[(String, Vec<u8>)]| -> Vec<(String, Vec<u8>)> {
        entries
            .iter()
            .filter(|(n, _)| n != "mimetype")
            .cloned()
            .collect()
    };
    if after.first().map(|(n, _)| n.as_str()) != Some("mimetype") {
        return Err("mimetype not first".into());
    }
    if kept(&before) != kept(&after) {
        return Err("an entry's local bytes changed".into());
    }
    let again = Container::open(&rewritten).map_err(|e| format!("reopen: {e}"))?;
    let listing = |c: &Container| {
        let files: Vec<_> = c
            .signature_files()
            .iter()
            .map(|f| (f.name().to_owned(), f.kind(), f.bytes().to_vec()))
            .collect();
        let objects: Vec<_> = c
            .data_objects()
            .iter()
            .map(|d| {
                let covered: Vec<String> = d.covered_by().iter().map(|s| (*s).to_owned()).collect();
                let mime = d.mime_type().map(str::to_owned);
                (d.name().to_owned(), mime, d.content().to_vec(), covered)
            })
            .collect();
        let deviations: Vec<Deviation> = c
            .deviations()
            .iter()
            .filter(|d| !kind(d).starts_with("Mimetype"))
            .cloned()
            .collect();
        (c.form(), files, objects, deviations)
    };
    if listing(container) != listing(&again) {
        return Err("reopened listing differs".into());
    }
    if again.to_bytes().map_err(|e| e.to_string())? != rewritten {
        return Err("second rewrite differs".into());
    }
    Ok(())
}

fn main() {
    let root = PathBuf::from(std::env::args().nth(1).expect("the dss checkout"));
    let mut paths = BTreeSet::new();
    for module in MODULES {
        files(&root.join(module).join("src/test/resources"), &mut paths);
    }
    let mut seen = BTreeSet::new();
    let mut totals: BTreeMap<String, usize> = BTreeMap::new();
    let mut count = |what: String| *totals.entry(what).or_default() += 1;
    for path in paths {
        let bytes = std::fs::read(&path).unwrap();
        let digest = sha2::Sha256::digest(&bytes);
        if !is_zip(&bytes) || !seen.insert(digest) {
            continue;
        }
        let id = format!(
            "{:02x}{:02x}{:02x}{:02x}",
            digest[0], digest[1], digest[2], digest[3]
        );
        let relative = path.strip_prefix(&root).unwrap().display().to_string();
        count("1 zip files distinct".into());
        if bytes.starts_with(b"PK\x03\x04") {
            count("1 zip files distinct, starting with a local header".into());
        }
        let names: Option<Vec<String>> = rades::trial::zip_locals(&bytes)
            .ok()
            .map(|entries| entries.into_iter().map(|(n, _)| n).collect());
        let mut scope = scope(names.as_deref());
        let container = match Container::open(&bytes) {
            Ok(container) => container,
            Err(error) => {
                if matches!(error, Error::Asic(rades::asic::AsicError::OpenDocument)) {
                    scope = "out: OpenDocument";
                }
                count(format!("2 {scope}"));
                count(format!("3 refused [{scope}]: {error}"));
                println!("{id} {relative}: refused [{scope}]: {error}");
                continue;
            }
        };
        count(format!("2 {scope}"));
        count(format!("3 opened [{scope}]"));
        let mut line = format!("{id} {relative}: {:?} [{scope}]", container.form());
        for deviation in container.deviations() {
            count(format!("4 deviation [{scope}] {}", kind(deviation)));
            let _ = write!(line, " {}", kind(deviation));
        }
        for file in container.signature_files() {
            match decode(file.kind(), &file) {
                Ok(what) => count(format!("5 decoded [{scope}] {:?}: {what}", file.kind())),
                Err(error) => {
                    count(format!(
                        "5 NOT decoded [{scope}] {:?}: {error}",
                        file.kind()
                    ));
                    let _ = write!(line, " | {} not decoded: {error}", file.name());
                }
            }
        }
        for object in container.data_objects() {
            let covered = if object.covered_by().is_empty() {
                "uncovered"
            } else {
                "covered"
            };
            count(format!("6 data objects [{scope}] {covered}"));
            if object.covered_by().is_empty() {
                let _ = write!(line, " | uncovered {:?}", object.name());
            }
        }
        match rewrite(&bytes, &container) {
            Ok(()) => count(format!("7 rewrite faithful [{scope}]")),
            Err(why) => {
                count(format!("7 rewrite FAILS [{scope}]: {why}"));
                let _ = write!(line, " | rewrite: {why}");
            }
        }
        println!("{line}");
    }
    println!();
    for (what, n) in totals {
        println!("{n:5}  {}", &what[2..]);
    }
}
