//! JAdES B-T golden vectors: rades' B-B cases time-stamped (`tests/jades/README.md`);
//! `oracles/dss` validates them and has DSS add the same tokens to compare.

mod common;

use common::jades_cases::{self, Found, HEADER};
use common::jades_table::{BB, BT, FIRST_TIME};

#[test]
fn each_case_matches_its_golden_vector() {
    let mut lines = vec![HEADER.to_owned()];
    let mut missing = Vec::new();
    for (i, case) in BT.iter().enumerate() {
        let time = FIRST_TIME + 3600 * (BB.len() + i) as u64;
        lines.push(case.line(time));
        match jades_cases::sign(case, time) {
            Some(jws) => common::assert_golden(&format!("jades/{}", case.file()), &jws),
            None => missing.push(case.name),
        }
    }
    lines.push(String::new());
    common::assert_golden("jades/cases-bt.tsv", lines.join("\n").as_bytes());
    let mut found = Found::new();
    jades_cases::manifest(BB, &mut found);
    let manifest = jades_cases::manifest(BT, &mut found);
    let manifest = format!(
        "# The B-T cases of tests/dss_jades_bt.rs: file, indication, level, content.\n{manifest}"
    );
    common::assert_golden("jades/manifest-bt.tsv", manifest.as_bytes());
    assert!(missing.is_empty(), "time stamps missing for {missing:?}");
}
