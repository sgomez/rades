//! JAdES B-B golden vectors of rades' own cases (`tests/jades/README.md`); `oracles/dss`
//! validates them and has DSS sign the same cases to compare.

mod common;

use base64ct::{Base64UrlUnpadded, Encoding as _};
use common::jades_cases::{self, Found, HEADER};
use common::jades_table::{BB, FIRST_TIME};
use rades::cades::SignerPath;
use rades::jades::{Jws, Options};
use rades::{DigestAlgorithm, SignatureAlgorithm, SigningTime};

#[test]
fn each_case_matches_its_golden_vector() {
    let mut lines = vec![HEADER.to_owned()];
    let mut missing = Vec::new();
    for (i, case) in BB.iter().enumerate() {
        let time = FIRST_TIME + 3600 * i as u64;
        lines.push(case.line(time));
        match jades_cases::sign(case, time) {
            Some(jws) => common::assert_golden(&format!("jades/{}", case.file()), &jws),
            None => missing.push(case.name),
        }
    }
    lines.push(String::new());
    common::assert_golden("jades/cases.tsv", lines.join("\n").as_bytes());
    let manifest = jades_cases::manifest(BB, &mut Found::new());
    let manifest = format!(
        "# The B-B cases of tests/dss_jades_bb.rs: file, indication, level, content. DSS's policy \
         leaves EdDSA out, so a sound Ed25519 signature is INDETERMINATE.\n{manifest}"
    );
    common::assert_golden("jades/manifest.tsv", manifest.as_bytes());
    assert!(missing.is_empty(), "time stamps missing for {missing:?}");
}

fn countersign(base: &str, targets: &[SignerPath], time: u64) -> Vec<u8> {
    let jws = Jws::open(&jades_cases::base_bytes(base)).unwrap();
    let time = SigningTime::from_unix_seconds(time).unwrap();
    let algorithm = SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256);
    let pending = jws
        .countersign(
            targets,
            &common::certificate("signer-ecdsa"),
            algorithm,
            time,
            &Options::default(),
        )
        .unwrap();
    let values: Vec<_> = pending
        .data_to_sign()
        .iter()
        .map(|d| common::sign_ecdsa("signer-ecdsa", d))
        .collect();
    pending.complete(&values).unwrap()
}

/// `text` with the first character of `value`, a base64url signature value in it, changed.
fn tampered(text: &str, value: &str) -> String {
    let first = if value.starts_with('A') { "B" } else { "A" };
    let changed = format!("{first}{}", &value[1..]);
    assert!(text.contains(value));
    text.replacen(value, &changed, 1)
}

/// A copy of a compact case with one payload character changed, and its manifest line.
fn tampered_payload(case: &str) -> String {
    let compact = String::from_utf8(jades_cases::base_bytes(case)).unwrap();
    let payload = compact.split('.').nth(1).unwrap();
    let file = format!("{case}-tampered.jws");
    common::assert_golden(
        &format!("jades/{file}"),
        tampered(&compact, payload).as_bytes(),
    );
    format!("{file}\tTOTAL_FAILED\tJAdES-BASELINE-B")
}

fn encoded(bytes: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(bytes)
}

/// What `cases.tsv` cannot say or DSS cannot build: countersignatures of a compact JWS, of
/// several signatures at once or of a countersignature, and tampered copies.
#[test]
fn the_other_cases_match_their_golden_vectors() {
    let time = FIRST_TIME + 3600 * 100;
    let mut manifest = vec![String::from(
        "# Cases of tests/dss_jades_bb.rs that cases.tsv has no line for: file, indication, level, content.",
    )];
    let compact = countersign("compact-rs256", &[SignerPath::signer(0)], time);
    common::assert_golden("jades/compact-rs256-countersign.json", &compact);
    manifest.push("#dss-signatures compact-rs256-countersign.json 2 0".into());
    manifest.push("compact-rs256-countersign.json\tTOTAL_PASSED\tJAdES-BASELINE-B".into());
    let both = countersign(
        "general-rs384-cosign",
        &[SignerPath::signer(0), SignerPath::signer(1)],
        time + 3600,
    );
    common::assert_golden("jades/general-rs384-cosign-countersign-both.json", &both);
    manifest.push("#dss-signatures general-rs384-cosign-countersign-both.json 4 0".into());
    manifest
        .push("general-rs384-cosign-countersign-both.json\tTOTAL_PASSED\tJAdES-BASELINE-B".into());
    let nested = countersign(
        "flattened-ps384-countersign",
        &[SignerPath::signer(0).countersignature(0)],
        time + 7200,
    );
    common::assert_golden("jades/flattened-ps384-countersign-nested.json", &nested);
    let opened = Jws::open(&nested).unwrap();
    assert_eq!(
        opened.signatures()[0].countersignatures()[0]
            .countersignatures()
            .len(),
        1
    );
    manifest.push("#dss-signatures flattened-ps384-countersign-nested.json 3 0".into());
    manifest.push("flattened-ps384-countersign-nested.json\tTOTAL_PASSED\tJAdES-BASELINE-B".into());

    for case in ["compact-rs256", "compact-ed25519"] {
        manifest.push(tampered_payload(case));
    }

    let cosigned = jades_cases::base_bytes("general-rs384-cosign");
    let second = encoded(Jws::open(&cosigned).unwrap().signatures()[1].signature_value());
    let text = tampered(std::str::from_utf8(&cosigned).unwrap(), &second);
    common::assert_golden(
        "jades/general-rs384-cosign-tampered-second.json",
        text.as_bytes(),
    );
    manifest.push("#dss-signatures general-rs384-cosign-tampered-second.json 1 1".into());
    manifest
        .push("general-rs384-cosign-tampered-second.json\tTOTAL_FAILED\tJAdES-BASELINE-B".into());

    let countersigned = jades_cases::base_bytes("flattened-ps384-countersign");
    let jws = Jws::open(&countersigned).unwrap();
    let component = &jws.signatures()[0].etsi_u()[0];
    let value = encoded(jws.signatures()[0].countersignatures()[0].signature_value());
    let inner = tampered(std::str::from_utf8(component.json()).unwrap(), &value);
    let raw = std::str::from_utf8(component.raw()).unwrap();
    let text =
        std::str::from_utf8(&countersigned)
            .unwrap()
            .replacen(raw, &encoded(inner.as_bytes()), 1);
    common::assert_golden(
        "jades/flattened-ps384-countersign-tampered.json",
        text.as_bytes(),
    );
    manifest.push("#dss-signatures flattened-ps384-countersign-tampered.json 1 1".into());
    manifest
        .push("flattened-ps384-countersign-tampered.json\tTOTAL_FAILED\tJAdES-BASELINE-B".into());

    let t = jades_cases::base_bytes("flattened-ps384-t");
    let jws = Jws::open(&t).unwrap();
    let component = &jws.signatures()[0].etsi_u()[0];
    let raw = std::str::from_utf8(component.raw()).unwrap();
    let json = std::str::from_utf8(component.json()).unwrap();
    let token = json.split("\"val\":\"").nth(1).unwrap();
    let digest_at = token.len() / 3;
    let flipped = if &token[digest_at..=digest_at] == "A" {
        "B"
    } else {
        "A"
    };
    let changed = format!(
        "{}{flipped}{}",
        &token[..digest_at],
        &token[digest_at + 1..]
    );
    let json = json.replacen(token, &changed, 1);
    let text = std::str::from_utf8(&t)
        .unwrap()
        .replacen(raw, &encoded(json.as_bytes()), 1);
    common::assert_golden(
        "jades/flattened-ps384-t-tampered-time-stamp.json",
        text.as_bytes(),
    );
    manifest
        .push("flattened-ps384-t-tampered-time-stamp.json\tTOTAL_PASSED\tJAdES-BASELINE-B".into());
    manifest.push(String::new());
    common::assert_golden("jades/manifest-more.tsv", manifest.join("\n").as_bytes());
}
