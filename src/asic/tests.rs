//! How many containers of a DSS checkout a rewrite keeps byte for byte but `mimetype`; `just
//! dss-asic` runs it, and nothing of DSS is committed.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use der::DateTime;
use sha2::Digest as _;

use super::Container;
use crate::zip;

/// The modules of DSS with ASiC test files.
pub(super) const MODULES: [&str; 3] = ["dss-asic-cades", "dss-asic-xades", "dss-asic-common"];
/// The rewrites that keep every entry at the oracles' version; the build may raise it, never
/// lower it.
const KEPT_FLOOR: usize = 152;

pub(super) fn files(dir: &Path, found: &mut BTreeSet<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files(&path, found);
        } else {
            found.insert(path);
        }
    }
}

/// Why the rewrite of `bytes` does not keep every entry but `mimetype`, if it does not.
fn changed(container: &Container, bytes: &[u8]) -> Option<String> {
    let rewritten = match container.write(DateTime::new(2026, 1, 1, 0, 0, 0).unwrap()) {
        Ok(rewritten) => rewritten,
        Err(error) => return Some(format!("not rewritten: {error}")),
    };
    let before = zip::read(bytes).unwrap();
    let after = match zip::read(&rewritten) {
        Ok(after) => after,
        Err(error) => return Some(format!("rewrite unreadable: {error}")),
    };
    if after.entries.first().map(|e| e.name.as_str()) != Some(super::names::MIMETYPE) {
        return Some("mimetype not first".to_owned());
    }
    let kept = |archive: &zip::Archive| -> Vec<(String, Option<Vec<u8>>)> {
        archive
            .entries
            .iter()
            .filter(|e| e.name != super::names::MIMETYPE)
            .map(|e| (e.name.clone(), e.raw.as_ref().map(|r| r.local.clone())))
            .collect()
    };
    if kept(&before) != kept(&after) {
        return Some("an entry changed".to_owned());
    }
    (before.comment != after.comment).then(|| "comment changed".to_owned())
}

#[test]
#[ignore = "needs a DSS checkout: `just dss-asic`"]
fn the_rewrites_of_a_dss_checkout_keep_every_entry_but_mimetype() {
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
    let mut kept = 0;
    let mut reasons: BTreeMap<String, usize> = BTreeMap::new();
    for path in paths {
        let bytes = std::fs::read(&path).unwrap();
        if !seen.insert(sha2::Sha256::digest(&bytes)) {
            continue;
        }
        let Ok(container) = Container::open(&bytes) else {
            continue;
        };
        opened += 1;
        match changed(&container, &bytes) {
            None => kept += 1,
            Some(reason) => *reasons.entry(reason).or_default() += 1,
        }
    }
    println!("{kept} of {opened} rewrites keep every entry but mimetype byte for byte");
    for (reason, n) in reasons {
        println!("{n:5} not kept: {reason}");
    }
    assert!(
        kept == opened && kept >= KEPT_FLOOR,
        "{kept} of {opened} rewrites keep every entry, the floor is {KEPT_FLOOR} of {KEPT_FLOOR}"
    );
}
