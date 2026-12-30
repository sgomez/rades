//! The signatures of `tests/revocation` and its `cases.tsv`, which DSS judges in `just oracles`.

use crate::common;

use std::collections::BTreeSet;

use rades::cades::{self, Certificates, Content, Options};
use rades::{Crl, DigestAlgorithm, SignatureAlgorithm, SigningTime};

/// 2026-06-01T00:00:00Z, before every revocation and CRL of the cases.
const SIGNING_TIME: u64 = 1_780_272_000;
/// Case, signature, revocation data, time, long-term verdict, basic verdict and token verdicts.
const COLUMNS: usize = 7;

fn assert_signs(golden: &str, signer: &str, ca: &str) {
    let signer = format!("../revocation/{signer}");
    let chain = vec![common::certificate(&format!("../revocation/{ca}"))];
    let pending = cades::sign(
        Content::Attached(&common::read("cades/content.txt")),
        &common::certificate(&signer),
        SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256),
        SigningTime::from_unix_seconds(SIGNING_TIME).unwrap(),
        &Options::default().certificates(Certificates::Chain(chain)),
    )
    .unwrap();
    let value = common::sign_ecdsa(&signer, &pending.data_to_sign()[0]);
    let signature = pending.complete(&[value]).unwrap();
    common::assert_golden(&format!("revocation/{golden}"), &signature);
}

#[test]
fn a_signature_under_the_revocation_ca() {
    assert_signs("bb.p7m", "signer", "ca");
}

#[test]
fn a_signature_under_a_ca_without_crl_sign() {
    assert_signs("bb-no-crl-sign.p7m", "signer-no-crl-sign", "ca-no-crl-sign");
}

#[test]
fn every_case_is_complete_and_every_file_has_a_case() {
    let cases = String::from_utf8(common::read("revocation/cases.tsv")).unwrap();
    let mut names = BTreeSet::new();
    let mut used = BTreeSet::new();
    for line in cases.lines().filter(|l| !l.is_empty() && !l.starts_with('#')) {
        let entry: Vec<_> = line.split_whitespace().collect();
        assert_eq!(entry.len(), COLUMNS, "{line}");
        assert!(names.insert(entry[0]), "{line}");
        assert_ne!(entry[4], entry[5], "`-` says that the basic verdict is the same: {line}");
        used.insert(entry[1].to_owned());
        used.extend(entry[2].split(',').filter(|data| *data != "-").map(String::from));
    }
    let files = std::fs::read_dir(common::path("revocation")).unwrap();
    let files = files.map(|file| file.unwrap().file_name().into_string().unwrap());
    let given = files.filter(|name| {
        let extension = name.rsplit('.').next().unwrap();
        !["crt", "key", "md", "sh", "tsv"].contains(&extension)
    });
    assert_eq!(used, given.collect());
}

#[test]
fn rades_reads_every_crl_of_the_cases() {
    let signer = common::certificate("../revocation/signer");
    let mut revoking = Vec::new();
    let mut undated = Vec::new();
    for file in std::fs::read_dir(common::path("revocation")).unwrap() {
        let name = file.unwrap().file_name().into_string().unwrap();
        if let Some(stem) = name.strip_suffix(".crl") {
            let crl = Crl::from_der(&common::read(&format!("revocation/{name}"))).unwrap();
            if crl.entry(signer.serial_number()).is_some() {
                revoking.push(stem.to_owned());
            }
            if crl.next_update().is_none() {
                undated.push(stem.to_owned());
            }
        }
    }
    revoking.sort();
    let expected = [
        "ca-on-hold",
        "ca-on-hold-before",
        "ca-revoked",
        "ca-revoked-before",
        "ca-revoked-expired",
        "ca-revoked-later",
        "ca-revoked-old",
    ];
    assert_eq!(revoking, expected);
    assert_eq!(undated, ["ca-no-next-update"]);
}
