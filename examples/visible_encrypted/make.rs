//! Signing and time-stamping, and the list of what the judge has to expect.

use std::fmt::Write as _;
use std::path::PathBuf;
use std::process::Command;

use rades::pades::{Document, Options};
use rades::time_stamp::{TimeStampRequest, TimeStampToken};
use rades::{DigestAlgorithm, Error, SigningTime};

use crate::common::pades::{RSA_SHA256, SIGNING_TIME};
use crate::common::{self, FixedRng, sign_rsa_pkcs1};

const ALLOWANCE: usize = 8192;

pub struct Output {
    directory: PathBuf,
    manifest: String,
}

impl Output {
    pub fn new(directory: PathBuf) -> Self {
        Self {
            directory,
            manifest: String::new(),
        }
    }

    /// Writes a PDF and what DSS should say: its password and the level of its last signature.
    pub fn write(&mut self, name: &str, pdf: &[u8], password: &str, level: &str) {
        std::fs::write(self.directory.join(format!("{name}.pdf")), pdf).unwrap();
        writeln!(self.manifest, "{name}\t{password}\t{level}").unwrap();
    }

    pub fn finish(self) {
        std::fs::write(self.directory.join("manifest.tsv"), self.manifest).unwrap();
    }

    pub fn token(&self, request: &TimeStampRequest) -> TimeStampToken {
        let file = |name: &str| self.directory.join(name);
        std::fs::write(file("tsa.serial"), "01").unwrap();
        std::fs::write(file("tsa.tsq"), request.as_bytes()).unwrap();
        let config = format!(
            "[tsa]\nserial = {}\nsigner_digest = sha256\ndefault_policy = 1.2.3.4.1\n\
             digests = sha256\naccuracy = secs:1\nordering = no\ntsa_name = yes\n\
             ess_cert_id_alg = sha256\n",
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
        let response = std::fs::read(file("tsa.tsr")).unwrap();
        request.check(&response).unwrap()
    }
}

pub fn open<'a>(pdf: &'a [u8], password: &str) -> Result<Document<'a>, Error> {
    if password.is_empty() {
        Document::open(pdf)
    } else {
        Document::open_with_password(pdf, password)
    }
}

pub fn sign(pdf: &[u8], password: &str, options: Options) -> Result<Vec<u8>, Error> {
    let time = SigningTime::from_unix_seconds(SIGNING_TIME).unwrap();
    let options = options
        .chain(vec![common::certificate("intermediate")])
        .seed([0x5a; 32])
        .time_stamp_allowance(ALLOWANCE);
    let certificate = common::certificate("signer-rsa");
    let pending = open(pdf, password)?.sign(&certificate, RSA_SHA256, time, &options)?;
    let value = sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
    let signed = pending.complete(&[value])?;
    assert!(signed.starts_with(pdf), "earlier bytes changed");
    Ok(signed)
}

/// Both routes to B-T: the document time stamp and the signature time stamp.
pub fn time_stamp(out: &mut Output, name: &str, pdf: &[u8], password: &str) {
    let document = open(pdf, password).unwrap();
    let pending = document
        .document_time_stamp(DigestAlgorithm::Sha256, ALLOWANCE, &mut FixedRng(0x92))
        .unwrap();
    let token = out.token(pending.request());
    let stamped = pending.complete(&token).unwrap();
    out.write(&format!("{name}.doc-ts"), &stamped, password, "T");

    let field = document.signature_fields().iter();
    let signed = field.rev().find(|field| field.signature().is_some());
    let field = signed.unwrap().name().to_owned();
    let request = document
        .signature_time_stamp_request(&field, DigestAlgorithm::Sha256, None, &mut FixedRng(0x93))
        .unwrap();
    let token = out.token(&request);
    let stamped = document.add_signature_time_stamp(&field, &token).unwrap();
    out.write(&format!("{name}.sig-ts"), &stamped, password, "T");
}
