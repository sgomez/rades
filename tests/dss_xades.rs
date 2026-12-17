//! Measures how many XML files of a DSS checkout rades opens, never committing them.
//!
//! `just dss-xades <DSS checkout>` prints the totals and the reason of each failure.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use rades::xades::Document;
use sha2::Digest as _;

/// DSS's XAdES test files, in a checkout.
const CORPUS: &str = "dss-xades/src/test/resources";
/// The files that open at the oracles' version; the build may raise it, never lower it.
/// The ones refused are the DOCTYPE, the malformed one and two in ISO-8859-2.
const OPENED_FLOOR: usize = 242;
/// The distinct XML files of the corpus at the oracles' version.
const DISTINCT: usize = 246;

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

fn is_markup(bytes: &[u8]) -> bool {
    bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes).first() == Some(&b'<')
}

#[test]
#[ignore = "needs a DSS checkout: `just dss-xades`"]
fn the_xml_files_of_a_dss_checkout_are_opened() {
    let input = std::env::var("RADES_DSS_XADES").expect("RADES_DSS_XADES: the DSS checkout");
    let mut paths = BTreeSet::new();
    files(&Path::new(&input).join(CORPUS), &mut paths);

    let mut seen = BTreeSet::new();
    let mut opened = 0;
    let mut refused: BTreeMap<String, usize> = BTreeMap::new();
    for path in paths {
        let bytes = std::fs::read(&path).unwrap();
        let digest = sha2::Sha256::digest(&bytes);
        if !is_markup(&bytes) || !seen.insert(digest) {
            continue;
        }
        match Document::open(&bytes) {
            Ok(_) => opened += 1,
            Err(error) => {
                println!("not opened {}: {error}", hex(&digest[..4]));
                *refused.entry(error.to_string()).or_default() += 1;
            }
        }
    }
    println!("{opened} of {} files opened", seen.len());
    for (reason, n) in refused {
        println!("{n:5} not opened: {reason}");
    }
    assert!(
        opened >= OPENED_FLOOR,
        "only {opened} files open, the floor is {OPENED_FLOOR}"
    );
    assert_eq!(
        seen.len(),
        DISTINCT,
        "the checkout is not the oracles' version"
    );
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
