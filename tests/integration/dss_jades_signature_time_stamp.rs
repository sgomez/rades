//! The B-T cases of `tests/jades/cases-signature-time-stamp.tsv`, made by augmenting JWS of rades
//! and DSS, those DSS cannot augment and a tampered `sigTst`; `oracles/dss` validates and
//! compares them.

use crate::common;

use base64ct::{Base64, Base64UrlUnpadded, Encoding as _};
use common::FixedRng;
use common::tsa::{stamp_jws, token};
use rades::DigestAlgorithm;
use rades::cades::SignerPath;
use rades::jades::{self, Jws, Options, Payload};

const TIME: u64 = 1_792_584_000;
const SHA256: DigestAlgorithm = DigestAlgorithm::Sha256;

/// Each JWS DSS augments too: its serialization, packaging and the detached content of the JWS.
const COMPARED: [(&str, &str, &str, &str); 4] = [
    ("flattened-rs256", "flattened", "attached", "-"),
    ("general-rs256", "general", "attached", "-"),
    ("cosign-general-rs256-es256", "general", "attached", "-"),
    (
        "dss-flattened-sigd-uri-hash-rs256",
        "flattened",
        "object-id-by-uri-hash",
        "data.bin",
    ),
];

fn file(base: &str) -> String {
    if base.starts_with("compact") || base.starts_with("dss-compact") {
        format!("{base}.jws")
    } else {
        format!("{base}.json")
    }
}

/// The JWS with each of `paths` stamped in turn, by the tokens `bt-jades-<name>-<position>`.
fn augment(base: &str, name: &str, paths: &[SignerPath]) -> Vec<u8> {
    let mut jws = common::read(&format!("jades/{}", file(base)));
    for (position, path) in paths.iter().enumerate() {
        let token = format!("bt-jades-{name}-{position}");
        jws = stamp_jws(&jws, path, SHA256, &token);
    }
    jws
}

fn signers(base: &str) -> Vec<SignerPath> {
    let count = Jws::open(&common::read(&format!("jades/{}", file(base))))
        .unwrap()
        .signatures()
        .len();
    (0..count).map(SignerPath::signer).collect()
}

fn assert_listed(file: &str, line: &str) {
    let text = String::from_utf8(common::read(&format!("jades/{file}"))).unwrap();
    assert!(
        text.lines().any(|l| l == line),
        "tests/jades/{file} lacks the line {line:?}"
    );
}

/// The manifest lines of a file in which DSS finds `passed` and `failed` signatures.
fn assert_judged(file: &str, passed: usize, failed: usize, content: &str) {
    let indication = if failed == 0 {
        "TOTAL_PASSED"
    } else {
        "TOTAL_FAILED"
    };
    let content = if content == "-" {
        String::new()
    } else {
        format!("\t{content}")
    };
    let manifest = "manifest-signature-time-stamp.tsv";
    assert_listed(
        manifest,
        &format!("#dss-signatures {file} {passed} {failed}"),
    );
    assert_listed(
        manifest,
        &format!("{file}\t{indication}\tJAdES-BASELINE-T{content}"),
    );
}

/// Writes or checks the golden vector of `name`, and that DSS finds every signature of it valid.
fn golden(name: &str, jws: &[u8], content: &str) {
    common::assert_golden(&format!("jades/{name}.json"), jws);
    let opened = Jws::open(jws).unwrap();
    let mut count = 0;
    let mut pending: Vec<&jades::Signature> = opened.signatures().iter().collect();
    while let Some(signature) = pending.pop() {
        count += 1;
        pending.extend(signature.countersignatures());
    }
    assert_judged(&format!("{name}.json"), count, 0, content);
}

#[test]
fn each_augmentation_dss_builds_matches_its_golden_vector() {
    for (base, form, packaging, content) in COMPARED {
        let name = format!("augment-{base}");
        golden(&name, &augment(base, &name, &signers(base)), content);
        let payload = if content == "-" {
            String::from("-")
        } else {
            format!("{content}:-:{content}")
        };
        assert_listed(
            "cases-signature-time-stamp.tsv",
            &format!(
                "{name}\t{form}\tT\t{packaging}\ttrue\trsa\tSHA-256\t{TIME}\t{payload}\taugment-of={base}"
            ),
        );
    }
}

#[test]
fn the_augmentations_dss_cannot_build_match_their_golden_vectors() {
    let nested = SignerPath::signer(0).countersignature(0);
    for (name, base, paths) in [
        (
            "augment-compact-rs256",
            "compact-rs256",
            vec![SignerPath::signer(0)],
        ),
        (
            "augment-dss-compact-rs256",
            "dss-compact-rs256",
            vec![SignerPath::signer(0)],
        ),
        (
            "augment-countersign-flattened-rs256-es256",
            "countersign-flattened-rs256-es256",
            vec![SignerPath::signer(0), nested],
        ),
        (
            "augment-dss-general-rsa-countersign",
            "dss-general-rsa-countersign",
            vec![
                SignerPath::signer(0),
                SignerPath::signer(0).countersignature(0),
            ],
        ),
    ] {
        golden(name, &augment(base, name, &paths), "-");
    }
}

#[test]
fn a_tampered_sigtst_drops_the_signature_to_b_b() {
    let name = "augment-flattened-rs256";
    let jws = String::from_utf8(common::read(&format!("jades/{name}.json"))).unwrap();
    let opened = Jws::open(jws.as_bytes()).unwrap();
    let component = opened.signatures()[0].components()[0].json().to_vec();
    let text = String::from_utf8(component.clone()).unwrap();
    let genuine = opened.signatures()[0].signature_time_stamps();
    let request = jades::content_time_stamp_request(
        Payload::Attached(&common::read("jades/hello.txt")),
        &Options::default(),
        SHA256,
        None,
        &mut FixedRng(0x91),
    )
    .unwrap();
    let other = token("bt-jades-ct", &request);
    let from = Base64::encode_string(genuine[0].as_bytes());
    let to = Base64::encode_string(other.as_bytes());
    assert!(text.contains(&from));
    let encoded = Base64UrlUnpadded::encode_string(&component);
    let tampered = jws.replacen(
        &encoded,
        &Base64UrlUnpadded::encode_string(text.replacen(&from, &to, 1).as_bytes()),
        1,
    );
    assert_ne!(tampered, jws);
    let file = format!("{name}-tampered-sigtst.json");
    common::assert_golden(&format!("jades/{file}"), tampered.as_bytes());
    assert_listed(
        "manifest-signature-time-stamp.tsv",
        &format!("{file}\tTOTAL_PASSED\tJAdES-BASELINE-B"),
    );
}
