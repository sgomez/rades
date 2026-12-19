//! Measures how many JWS files of a DSS checkout rades reads as DSS's own tests expect, never
//! committing them.
//!
//! `just dss-jades <DSS checkout>` prints the totals and the reason of each mismatch.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use rades::jades::{Defect, Jws, Signature};

/// DSS's JAdES validation files, in a checkout.
const CORPUS: &str = "dss-jades/src/test/resources/validation";
/// The JWS files of the corpus at the oracles' version.
const FILES: usize = 62;
/// The files read as DSS's tests expect; the build may raise it, never lower it.
const MATCHED_FLOOR: usize = 61;
/// The files above B-T, whose LT and LTA components come back raw.
const ABOVE_B_T: usize = 11;
/// The `etsiU` components of B-LT and B-LTA (TS 119 182-1, sections 5.3.5, 5.3.6 and annex A).
const LT_AND_LTA: &[&str] = &[
    "xVals",
    "rVals",
    "axVals",
    "arVals",
    "anyValData",
    "tstVD",
    "xRefs",
    "rRefs",
    "axRefs",
    "arRefs",
    "sigRTst",
    "rfsTst",
    "arcTst",
];

/// What DSS's test of a file expects of it.
enum Expected {
    /// DSS's test finds no structural fault: rades opens it without defects.
    Clean,
    /// DSS's test finds the file not ETSI or its structure invalid: rades lists these defects.
    Defects(Vec<Defect>),
    /// DSS's test fails to read it: rades refuses it.
    Refused,
    /// DSS's test reads no signature in it: rades gives none.
    NoSignature,
}

/// What DSS's test of the file `name`, relative to the corpus, expects of it.
fn expected(name: &str) -> Expected {
    let named = |name: &str| name.to_owned();
    let not_critical = |name: &str| Defect::NotCritical { name: named(name) };
    let registered = |name: &str| Defect::CritRegistered { name: named(name) };
    let absent = |name: &str| Defect::CritAbsent { name: named(name) };
    Expected::Defects(match name {
        "dss2620/jades-b-level-with-etsiu-in-crit.json" => vec![absent("etsiU")],
        "dss2620/jades-with-b64-not-in-crit.json" => vec![not_critical("b64")],
        "dss2620/jades-with-crit-string-type.json" => vec![Defect::CritNotArray],
        "dss2620/jades-with-crit-with-duplicated-header.json" => vec![Defect::CritRepeated {
            name: named("sigT"),
        }],
        "dss2620/jades-with-crit-with-wrong-entry-type.json" => vec![Defect::CritEntryNotString],
        "dss2620/jades-with-critical-headers-in-crit.json" => {
            ["alg", "cty", "kid", "x5t#S256", "x5c", "typ"]
                .into_iter()
                .map(registered)
                .collect()
        }
        "dss2620/jades-with-empty-crit.json" => vec![Defect::CritEmpty],
        "dss2620/jades-with-extra-crit-entry.json" => vec![absent("sigPl")],
        "dss2620/jades-with-notBefore-header-in-crit.json" => {
            vec![Defect::CritNotJades { name: named("nbf") }]
        }
        "jades-b-iat-and-sigt.json" => vec![Defect::IatAndSigT],
        "jades-b-no-signing-time.json" => vec![Defect::NoSigningTime],
        "jades-with-mixed-etsiU-type.json" => vec![Defect::MixedComponents],
        "jades-wrong-etsiu-type.json" => vec![Defect::ComponentsNotArray],
        "jades-wrong-x5c-header.json" => vec![Defect::Malformed {
            name: "x5c",
            reason: "not an array of base64 certificates",
        }],
        "jades-with-double-sigt.json" | "malformed-jades-serialization.json" => {
            return Expected::Refused;
        }
        "jws-serialization-no-signatures.json" => return Expected::NoSignature,
        _ => return Expected::Clean,
    })
}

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

fn is_above_b_t(signature: &Signature) -> bool {
    signature
        .components()
        .iter()
        .any(|c| c.name().is_some_and(|name| LT_AND_LTA.contains(&name)))
}

/// Why `outcome` is not what DSS's test expects, if it is not.
fn mismatch(expected: &Expected, outcome: &Result<Jws, rades::Error>) -> Option<String> {
    let found = |jws: &Jws| -> Vec<Defect> {
        jws.signatures()
            .iter()
            .flat_map(|s| s.defects().iter().cloned())
            .collect()
    };
    match (expected, outcome) {
        (Expected::Clean, Ok(jws)) if found(jws).is_empty() => None,
        (Expected::Defects(defects), Ok(jws)) if found(jws) == *defects => None,
        (Expected::Refused | Expected::NoSignature, Err(_)) => None,
        (Expected::NoSignature, Ok(jws)) if jws.signatures().is_empty() => None,
        (_, Ok(jws)) => Some(format!(
            "opened with defects [{}]",
            found(jws)
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("; ")
        )),
        (_, Err(error)) => Some(format!("refused: {error}")),
    }
}

#[test]
#[ignore = "needs a DSS checkout: `just dss-jades`"]
fn the_jws_files_of_a_dss_checkout_read_as_dss_expects() {
    let input = std::env::var("RADES_DSS_JADES").expect("RADES_DSS_JADES: the DSS checkout");
    let root = Path::new(&input).join(CORPUS);
    let mut paths = BTreeSet::new();
    files(&root, &mut paths);

    let (mut clean, mut defective, mut refused) = (0, 0, 0);
    let (mut matched, mut above_b_t) = (0, 0);
    for path in &paths {
        let name = path.strip_prefix(&root).unwrap().display().to_string();
        let outcome = Jws::open(&std::fs::read(path).unwrap());
        match &outcome {
            Ok(jws) if jws.signatures().iter().all(|s| s.defects().is_empty()) => clean += 1,
            Ok(_) => defective += 1,
            Err(_) => refused += 1,
        }
        if let Ok(jws) = &outcome {
            if jws.signatures().iter().any(is_above_b_t) {
                above_b_t += 1;
            }
        }
        match mismatch(&expected(&name), &outcome) {
            None => matched += 1,
            Some(reason) => println!("mismatch {name}: {reason}"),
        }
    }
    println!(
        "{} files: {clean} opened clean, {defective} opened with defects, {refused} refused",
        paths.len()
    );
    println!("{matched} of {} read as DSS's tests expect", paths.len());
    println!("{above_b_t} above B-T opened with their LT and LTA components raw");
    assert_eq!(
        paths.len(),
        FILES,
        "the checkout is not the oracles' version"
    );
    assert!(
        matched >= MATCHED_FLOOR,
        "only {matched} files read as DSS's tests expect, the floor is {MATCHED_FLOOR}"
    );
    assert_eq!(above_b_t, ABOVE_B_T, "a file above B-T was not opened");
}
