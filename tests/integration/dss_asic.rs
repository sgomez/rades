//! Measures how many ZIP files of a DSS checkout rades opens as ASiC, never committing them.
//!
//! `just dss-asic <DSS checkout>` prints the totals and the reason of each file left out.

use crate::common;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use rades::Error;
use rades::asic::{AsicError, Container, SignatureKind};
use sha2::Digest as _;

/// The modules of DSS with ASiC test files.
const MODULES: [&str; 3] = ["dss-asic-cades", "dss-asic-xades", "dss-asic-common"];
/// The files that open at the oracles' version; the build may raise it, never lower it.
const OPENED_FLOOR: usize = 152;
/// The opened files with signature files, all of whose signature files decode.
const SIGNED_FLOOR: usize = 70;
/// The distinct ZIP files of the corpus at the oracles' version.
const DISTINCT: usize = 169;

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

/// The entry names of the central directory, lowercased.
fn names(bytes: &[u8]) -> Vec<String> {
    let le16 = |at: usize| usize::from(u16::from_le_bytes([bytes[at], bytes[at + 1]]));
    let end = bytes.windows(4).rposition(|w| w == b"PK\x05\x06").unwrap();
    let mut at = u32::from_le_bytes(bytes[end + 16..end + 20].try_into().unwrap()) as usize;
    let mut names = Vec::new();
    while bytes.get(at..at + 4) == Some(b"PK\x01\x02") {
        let (name, extra, comment) = (le16(at + 28), le16(at + 30), le16(at + 32));
        let raw = &bytes[at + 46..at + 46 + name];
        names.push(String::from_utf8_lossy(raw).to_lowercase());
        at += 46 + name + extra + comment;
    }
    names
}

/// Whether the file is signed by the names of its entries and has neither an evidence record nor
/// an archive manifest, which the first release does not read.
#[allow(
    clippy::case_sensitive_file_extension_comparisons,
    reason = "lowercased"
)]
fn in_scope(bytes: &[u8]) -> bool {
    let names = names(bytes);
    let signed = names.iter().any(|n| {
        n.starts_with("meta-inf/")
            && (n.ends_with(".p7s") && n.contains("signature")
                || n.ends_with(".xml") && n.contains("signatures")
                || n.ends_with(".tst") && n.contains("timestamp"))
    });
    signed
        && !names
            .iter()
            .any(|n| n.contains("evidencerecord") || n.contains("asicarchivemanifest"))
}

/// Why a signature file does not decode, if it does not.
fn undecoded(container: &Container) -> Vec<String> {
    let mut reasons = Vec::new();
    for file in container.signature_files() {
        let decoded = match file.kind() {
            SignatureKind::Cades => file.cades().map(drop),
            SignatureKind::Xades => file.xades().map(drop),
            SignatureKind::TimeStamp => file.time_stamp().map(drop),
            _ => Ok(()),
        };
        if let Err(error) = decoded {
            reasons.push(format!("{:?}: {error}", file.kind()));
        }
    }
    reasons
}

#[test]
#[ignore = "needs a DSS checkout: `just dss-asic`"]
fn the_zip_files_of_a_dss_checkout_are_opened() {
    let input = std::env::var("RADES_DSS_ASIC").expect("RADES_DSS_ASIC: the DSS checkout");
    let mut paths = BTreeSet::new();
    for module in MODULES {
        files(
            &Path::new(&input).join(module).join("src/test/resources"),
            &mut paths,
        );
    }

    let mut seen = BTreeSet::new();
    let mut opened = 0;
    let mut signed = 0;
    let mut decoded = 0;
    let mut left_out: BTreeMap<String, usize> = BTreeMap::new();
    let mut undecoded_reasons: BTreeMap<String, usize> = BTreeMap::new();
    let mut deviations: BTreeMap<String, usize> = BTreeMap::new();
    for path in paths {
        let bytes = std::fs::read(&path).unwrap();
        let digest = sha2::Sha256::digest(&bytes);
        if !is_zip(&bytes) || !seen.insert(digest) {
            continue;
        }
        let id = common::hex(&digest[..4]);
        match Container::open(&bytes) {
            Ok(container) => {
                opened += 1;
                for deviation in container.deviations() {
                    let name = format!("{deviation:?}");
                    let kind = name.split([' ', '{']).next().unwrap_or_default();
                    *deviations.entry(kind.to_owned()).or_default() += 1;
                }
                if in_scope(&bytes) {
                    signed += 1;
                    let reasons = undecoded(&container);
                    if reasons.is_empty() {
                        decoded += 1;
                    }
                    for reason in reasons {
                        println!("not decoded {id}: {reason}");
                        *undecoded_reasons.entry(reason).or_default() += 1;
                    }
                }
            }
            Err(error) => {
                let reason = match error {
                    Error::Asic(AsicError::OpenDocument) => "opendocument, refused".to_owned(),
                    other => format!("damaged: {other}"),
                };
                println!("not opened {id}: {reason}");
                *left_out.entry(reason).or_default() += 1;
            }
        }
    }
    println!("{opened} of {} files opened", seen.len());
    println!("{decoded} of {signed} signed files with every signature file decoded");
    for (reason, n) in left_out {
        println!("{n:5} not opened: {reason}");
    }
    for (reason, n) in undecoded_reasons {
        println!("{n:5} not decoded: {reason}");
    }
    for (kind, n) in deviations {
        println!("{n:5} deviation: {kind}");
    }
    assert!(
        opened >= OPENED_FLOOR,
        "only {opened} files open, the floor is {OPENED_FLOOR}"
    );
    assert!(
        signed >= SIGNED_FLOOR && decoded == signed,
        "{decoded} of {signed} signed files decode, the floor is {SIGNED_FLOOR} of {SIGNED_FLOOR}"
    );
    assert_eq!(
        seen.len(),
        DISTINCT,
        "the checkout is not the oracles' version"
    );
}
