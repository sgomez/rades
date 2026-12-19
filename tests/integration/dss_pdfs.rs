//! Measures how many PDFs of a DSS checkout rades opens and signs, never committing them.
//!
//! `just dss-pdfs <DSS checkout> <output directory>` writes each file it signs, and prints the
//! totals and the reason of each failure. Needs OpenSSL for the test TSA.

use crate::common;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;

use common::pades::{RSA_SHA256, SIGNING_TIME};
use common::{SeededRng, sign_rsa_pkcs1};
use rades::pades::{Document, Options, PdfError};
use rades::time_stamp::{TimeStampRequest, TimeStampToken};
use rades::{DigestAlgorithm, Error, SigningTime};
use sha2::Digest as _;

const RESERVED: usize = 8192;
/// Those that open the encrypted PDFs of DSS's own tests, besides the empty one.
const PASSWORDS: [&str; 2] = [" ", "AAAA"];
const TSA_CONFIG: &str = "signer_digest = sha256
default_policy = 1.2.3.4.1
digests = sha256, sha384, sha512
accuracy = secs:1
ordering = no
tsa_name = yes
ess_cert_id_alg = sha256
";

/// The PDF with the first password that lets it be signed, or else the first that opens it.
fn open(bytes: &[u8]) -> Result<(Document<'_>, &'static str), Error> {
    let mut opened = Document::open(bytes).map(|document| (document, ""));
    let stopped = match &opened {
        Ok((document, _)) => !document.permissions().new_field,
        Err(error) => *error == PdfError::PasswordNeeded.into(),
    };
    for password in PASSWORDS.into_iter().filter(|_| stopped) {
        if let Ok(document) = Document::open_with_password(bytes, password) {
            if document.permissions().new_field {
                return Ok((document, password));
            }
            opened = opened.or(Ok((document, password)));
        }
    }
    opened
}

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
        let (document, password) = match open(&bytes) {
            Ok(opened) => opened,
            Err(error) => {
                println!("not opened {id}: {error}");
                count(format!("not opened: {error}"));
                continue;
            }
        };
        count("opened".into());
        // Some permissions allow only the fields that are there.
        let empty = document
            .signature_fields()
            .iter()
            .find(|field| field.signature().is_none());
        let options = match empty {
            Some(field) if !document.permissions().new_field => options.clone().field(field.name()),
            _ => options.clone(),
        };
        let encrypted = document.is_encrypted();
        if encrypted {
            count("encrypted, opened".into());
        }
        let pending = match document.sign(
            &certificate,
            RSA_SHA256,
            time,
            &options,
            &mut SeededRng::new(1),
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
        if encrypted {
            count("encrypted, signed".into());
        }
        // `Corpus.java` opens the three files with it.
        std::fs::write(out.join(format!("{id}.password")), password).unwrap();
        std::fs::write(out.join(format!("{id}.in.pdf")), &bytes).unwrap();
        std::fs::write(out.join(format!("{id}.pdf")), &signed).unwrap();
        if !document.permissions().new_field {
            count("signed, but the permissions allow no document time stamp".into());
            continue;
        }

        let stamp = Document::open_with_password(&signed, password)
            .unwrap()
            .document_time_stamp(DigestAlgorithm::Sha256, RESERVED, &mut SeededRng::new(2))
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
