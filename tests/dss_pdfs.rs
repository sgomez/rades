//! Measures how many PDFs of a DSS checkout rades opens and signs, never committing them.
//!
//! `just dss-pdfs <DSS checkout> <output directory>` writes each file it signs, and prints the
//! totals and the reason of each failure. Needs OpenSSL for the test TSA.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;

use common::pades::{RSA_SHA256, SIGNING_TIME};
use common::{FixedRng, sign_rsa_pkcs1};
use rades::pades::{Document, Options};
use rades::time_stamp::{TimeStampRequest, TimeStampToken};
use rades::{DigestAlgorithm, SigningTime};
use sha2::Digest as _;

const RESERVED: usize = 8192;
const TSA_CONFIG: &str = "signer_digest = sha256
default_policy = 1.2.3.4.1
digests = sha256, sha384, sha512
accuracy = secs:1
ordering = no
tsa_name = yes
ess_cert_id_alg = sha256
";

fn pdfs(dir: &Path, found: &mut BTreeSet<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            pdfs(&path, found);
        } else if path
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("pdf"))
        {
            found.insert(path);
        }
    }
}

/// The token of the test TSA for `request`, with its working files in `dir`.
fn token(dir: &Path, request: &TimeStampRequest) -> TimeStampToken {
    let file = |name: &str| dir.join(name);
    std::fs::write(file("tsa.serial"), "01").unwrap();
    std::fs::write(file("tsa.tsq"), request.as_bytes()).unwrap();
    let config = format!(
        "[tsa]\nserial = {}\n{TSA_CONFIG}",
        file("tsa.serial").display()
    );
    std::fs::write(file("tsa.cnf"), config).unwrap();
    let done = Command::new("openssl")
        .args(["ts", "-reply", "-section", "tsa", "-config"])
        .arg(file("tsa.cnf"))
        .arg("-queryfile")
        .arg(file("tsa.tsq"))
        .arg("-signer")
        .arg(common::path("pki/tsa.crt"))
        .arg("-inkey")
        .arg(common::path("pki/tsa.key"))
        .arg("-out")
        .arg(file("tsa.tsr"))
        .output()
        .unwrap();
    assert!(done.status.success(), "{done:?}");
    request
        .check(&std::fs::read(file("tsa.tsr")).unwrap())
        .unwrap()
}

#[test]
#[ignore = "needs a DSS checkout: `just dss-pdfs`"]
fn the_pdfs_of_a_dss_checkout_are_opened_and_signed() {
    let input = std::env::var("RADES_DSS_PDFS").expect("RADES_DSS_PDFS: the DSS checkout");
    let out = PathBuf::from(std::env::var("RADES_DSS_OUT").expect("RADES_DSS_OUT: a directory"));
    std::fs::create_dir_all(&out).unwrap();
    let mut files = BTreeSet::new();
    pdfs(Path::new(&input), &mut files);

    let certificate = common::certificate("signer-rsa");
    let options = Options::default().chain(vec![common::certificate("intermediate")]);
    let time = SigningTime::from_unix_seconds(SIGNING_TIME).unwrap();
    let mut seen = BTreeSet::new();
    let mut totals: BTreeMap<String, usize> = BTreeMap::new();
    let mut count = |what: String| *totals.entry(what).or_default() += 1;

    for path in files {
        let bytes = std::fs::read(&path).unwrap();
        let digest = sha2::Sha256::digest(&bytes);
        if !seen.insert(digest) {
            continue;
        }
        count("distinct".into());
        let id = common::hex(&digest[..4]);
        let document = match Document::open(&bytes) {
            Ok(document) => document,
            Err(error) => {
                println!("not opened {id}: {error}");
                count(format!("not opened: {error}"));
                continue;
            }
        };
        count("opened".into());
        let pending = match document.sign(
            &certificate,
            RSA_SHA256,
            time,
            &options,
            &mut FixedRng(0x91),
        ) {
            Ok(pending) => pending,
            Err(error) => {
                println!("not signed {id}: {error}");
                count(format!("not signed: {error}"));
                continue;
            }
        };
        let value = sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
        let signed = pending.complete(&[value]).unwrap();
        assert!(signed.starts_with(&bytes), "{id} changed its earlier bytes");
        count("signed".into());
        std::fs::write(out.join(format!("{id}.in.pdf")), &bytes).unwrap();
        std::fs::write(out.join(format!("{id}.pdf")), &signed).unwrap();

        let stamp = Document::open(&signed)
            .unwrap()
            .document_time_stamp(DigestAlgorithm::Sha256, RESERVED, &mut FixedRng(0x92))
            .unwrap();
        let response = token(&out, stamp.request());
        let stamped = stamp.complete(&response).unwrap();
        std::fs::write(out.join(format!("{id}.t.pdf")), stamped).unwrap();
        count("time-stamped".into());
    }
    for (what, n) in totals {
        println!("{n:5} {what}");
    }
}
