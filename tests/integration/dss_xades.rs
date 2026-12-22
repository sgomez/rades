//! Measures how many XML files of a DSS checkout rades opens and validates, never committing them.
//!
//! `just dss-xades <DSS checkout>` prints the totals and the reason of each failure.

mod validation;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use rades::xades::Document;
use sha2::Digest as _;

/// DSS's XAdES test files, in a checkout.
const CORPUS: &str = "dss-xades/src/test/resources";
/// The files that open at the oracles' version; the build may raise it, never lower it.
/// The ones refused are the DOCTYPE and the malformed one.
const OPENED_FLOOR: usize = 244;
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

/// The distinct XML files under `dir`, each with its bytes.
fn markup_files(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut paths = BTreeSet::new();
    files(dir, &mut paths);
    let mut seen = BTreeSet::new();
    let read = paths.into_iter().map(|path| {
        let bytes = std::fs::read(&path).unwrap();
        (path, bytes)
    });
    read.filter(|(_, bytes)| is_markup(bytes) && seen.insert(sha2::Sha256::digest(bytes)))
        .collect()
}

#[test]
#[ignore = "needs a DSS checkout: `just dss-xades`"]
fn the_xml_files_of_a_dss_checkout_are_opened() {
    let input = std::env::var("RADES_DSS_XADES").expect("RADES_DSS_XADES: the DSS checkout");
    let corpus = Path::new(&input).join(CORPUS);
    let found = markup_files(&corpus);

    let mut opened = 0;
    let mut refused: BTreeMap<String, usize> = BTreeMap::new();
    for (path, bytes) in &found {
        match Document::open(bytes) {
            Ok(_) => opened += 1,
            Err(error) => {
                let file = path.strip_prefix(&corpus).unwrap().display();
                println!("not opened {file}: {error}");
                *refused.entry(error.to_string()).or_default() += 1;
            }
        }
    }
    println!("{opened} of {} files opened", found.len());
    for (reason, n) in refused {
        println!("{n:5} not opened: {reason}");
    }
    assert!(
        opened >= OPENED_FLOOR,
        "only {opened} files open, the floor is {OPENED_FLOOR}"
    );
    assert_eq!(
        found.len(),
        DISTINCT,
        "the checkout is not the oracles' version"
    );
}
