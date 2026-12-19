//! Opens every JWS of a DSS checkout, never committing them.
//!
//! `just dss-jades <DSS checkout>` prints, per file, whether it opens, its defects or why it is
//! refused, then the totals.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use rades::jades::{Jws, Signature};

/// DSS's JAdES test files, in a checkout.
const CORPUS: &str = "dss-jades/src/test/resources";
/// The JWS files of the corpus at the oracles' version, and one malformed on purpose.
const FILES: usize = 62;
/// The files DSS's own tests refuse or find faulty in their structure, `crit` or signing time.
const FAULTY: [&str; 18] = [
    "dss2620/jades-b-level-with-etsiu-in-crit.json",
    "dss2620/jades-with-b64-not-in-crit.json",
    "dss2620/jades-with-crit-string-type.json",
    "dss2620/jades-with-crit-with-duplicated-header.json",
    "dss2620/jades-with-crit-with-wrong-entry-type.json",
    "dss2620/jades-with-critical-headers-in-crit.json",
    "dss2620/jades-with-empty-crit.json",
    "dss2620/jades-with-extra-crit-entry.json",
    "dss2620/jades-with-notBefore-header-in-crit.json",
    "jades-b-iat-and-sigt.json",
    "jades-b-no-signing-time.json",
    "jades-with-double-sigt.json",
    "jades-with-mixed-etsiU-type.json",
    "jades-wrong-etsiu-type.json",
    "jades-wrong-x5c-header.json",
    "malformed-jades-serialization.json",
    "serialization-wrong-payload-type.json",
    "simple-detached-wrong-algo.json",
];
/// Refused by rades and accepted by DSS: `crit` names `exp`, which rades does not process.
const STRICTER: [&str; 1] = ["dss2620/jades-with-expiration-time-header-in-crit.json"];

fn files(dir: &Path, found: &mut BTreeSet<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files(&path, found);
        } else if path.extension().is_some_and(|e| e == "json") {
            found.insert(path);
        }
    }
}

fn defects(signatures: &[Signature], out: &mut Vec<String>) {
    for signature in signatures {
        out.extend(signature.defects().iter().map(ToString::to_string));
        defects(signature.countersignatures(), out);
    }
}

fn count(signatures: &[Signature]) -> usize {
    signatures
        .iter()
        .map(|s| 1 + count(s.countersignatures()))
        .sum()
}

#[test]
#[ignore = "needs a DSS checkout: `just dss-jades`"]
fn the_jws_files_of_a_dss_checkout_are_opened() {
    let input = std::env::var("RADES_DSS_JADES").expect("RADES_DSS_JADES: the DSS checkout");
    let root = Path::new(&input).join(CORPUS);
    let mut paths = BTreeSet::new();
    files(&root, &mut paths);
    paths.retain(|p| p.parent() != Some(root.as_path()));

    let (mut clean, mut defective, mut refused) = (0, 0, 0);
    let mut faulty = BTreeSet::new();
    for path in &paths {
        let name = path
            .strip_prefix(root.join("validation"))
            .unwrap()
            .display()
            .to_string();
        match Jws::open(&std::fs::read(path).unwrap()) {
            Ok(jws) => {
                let mut found = Vec::new();
                defects(jws.signatures(), &mut found);
                let signatures = count(jws.signatures());
                if found.is_empty() {
                    clean += 1;
                    println!("opened  {name}: {signatures} signatures");
                } else {
                    defective += 1;
                    faulty.insert(name.clone());
                    println!(
                        "defects {name}: {signatures} signatures; {}",
                        found.join("; ")
                    );
                }
            }
            Err(error) => {
                refused += 1;
                faulty.insert(name.clone());
                println!("refused {name}: {error}");
            }
        }
    }
    println!(
        "{} files: {clean} opened clean, {defective} opened with defects, {refused} refused",
        paths.len()
    );
    assert_eq!(
        paths.len(),
        FILES,
        "the checkout is not the oracles' version"
    );
    let expected: BTreeSet<String> = FAULTY
        .iter()
        .chain(&STRICTER)
        .map(|&f| f.to_owned())
        .collect();
    assert_eq!(faulty, expected);
}
