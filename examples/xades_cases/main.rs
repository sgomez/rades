//! Our own XAdES B-B and B-T cases, signed by rades: `cargo run --release --example xades_cases
//! <out>`. Writes the case directory of `examples/xades-trial.md`. Needs `openssl` for the test TSA.

#![allow(
    missing_docs,
    clippy::must_use_candidate,
    clippy::double_ended_iterator_last,
    clippy::case_sensitive_file_extension_comparisons,
    clippy::unused_self,
    clippy::needless_pass_by_value
)]
#[path = "../../tests/common/mod.rs"]
mod common;
mod inputs;
mod list;
mod tsa;

use std::collections::HashMap;
use std::path::PathBuf;

use rades::xades::{
    self, Canonicalization, DetachedContent, DetachedDocument, Document, Enveloped, Enveloping,
    Options, PendingSignature, Signer,
};
use rades::{
    CommitmentType, DigestAlgorithm, ExplicitPolicy, ObjectIdentifier, PolicyHashAlgorithm,
    SignatureAlgorithm, SignerAttributesV2, SignerLocation, SigningTime,
};

pub const TIME: u64 = 1_792_584_000;
pub const POLICY_TEXT: &[u8] = b"rades test policy";

/// A detached file: extension, MIME type, bytes, and whether rades gets only its digest.
#[derive(Clone)]
pub struct Detached {
    pub ext: &'static str,
    pub mime: &'static str,
    pub bytes: Vec<u8>,
    pub by_digest: bool,
}

/// One line of `cases.tsv`.
pub struct Case {
    pub name: &'static str,
    pub packaging: &'static str,
    pub level: &'static str,
    pub signer: &'static str,
    pub digest: DigestAlgorithm,
    pub c14n: Canonicalization,
    pub time: u64,
    pub input: &'static str,
    pub options: String,
    pub detached: Vec<Detached>,
}

pub struct Cases {
    dir: PathBuf,
    lines: Vec<String>,
    outputs: HashMap<&'static str, Vec<u8>>,
    detached: HashMap<&'static str, Vec<Detached>>,
    inputs: HashMap<&'static str, Vec<u8>>,
    origins: HashMap<&'static str, String>,
}

fn digest_name(d: DigestAlgorithm) -> &'static str {
    match d {
        DigestAlgorithm::Sha256 => "SHA-256",
        DigestAlgorithm::Sha384 => "SHA-384",
        _ => "SHA-512",
    }
}

pub fn base64(bytes: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            out.push(if i <= chunk.len() {
                char::from(A[(n >> (18 - 6 * i)) as usize & 63])
            } else {
                '='
            });
        }
    }
    out
}

impl Case {
    fn options(&self) -> HashMap<&str, &str> {
        self.options
            .split(',')
            .filter(|o| !o.is_empty() && *o != "-")
            .map(|o| o.split_once('=').unwrap_or((o, "")))
            .collect()
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        match self.signer {
            "rsa" => SignatureAlgorithm::RsaPkcs1v15(self.digest),
            "rsa-pss" => SignatureAlgorithm::RsaPss(self.digest),
            _ => SignatureAlgorithm::Ecdsa(self.digest),
        }
    }

    fn rades_options(&self) -> Options {
        let o = self.options();
        let mut options = Options::default().canonicalization(self.c14n);
        if o.contains_key("chain") {
            options = options.chain(vec![common::certificate("intermediate")]);
        }
        if o.contains_key("keyinfo-signed") {
            options = options.sign_key_info();
        }
        if let Some(oid) = o.get("policy") {
            let digest = <sha2::Sha256 as sha2::Digest>::digest(POLICY_TEXT).to_vec();
            options = options.signature_policy(ExplicitPolicy::new(
                ObjectIdentifier::new_unwrap(oid),
                PolicyHashAlgorithm::Digest(DigestAlgorithm::Sha256),
                digest,
            ));
        }
        if let Some(c) = o.get("commitment") {
            options = options.commitment_type(match *c {
                "proof-of-origin" => CommitmentType::ProofOfOrigin,
                "proof-of-receipt" => CommitmentType::ProofOfReceipt,
                "proof-of-delivery" => CommitmentType::ProofOfDelivery,
                "proof-of-sender" => CommitmentType::ProofOfSender,
                "proof-of-approval" => CommitmentType::ProofOfApproval,
                _ => CommitmentType::ProofOfCreation,
            });
        }
        if let Some(role) = o.get("role") {
            options = options.signer_attributes(SignerAttributesV2::claimed_roles([*role]));
        }
        if let Some(place) = o.get("place") {
            let (city, country) = place.split_once('/').unwrap();
            options =
                options.signer_location(SignerLocation::new().locality(city).country(country));
        }
        if let Some(parent) = o.get("parent") {
            options = options.parent(*parent);
        }
        options
    }
}

impl Cases {
    fn signer_name(case: &Case) -> &'static str {
        if case.signer == "ecdsa" {
            "signer-ecdsa"
        } else {
            "signer-rsa"
        }
    }

    fn finish(&self, case: &Case, mut pending: PendingSignature) -> Vec<u8> {
        if case.options().contains_key("content-time-stamp") {
            let request = pending
                .content_time_stamp_request(case.digest, None, &mut common::FixedRng(0x51))
                .unwrap();
            pending = pending
                .add_content_time_stamp(&tsa::token(&self.dir, &request))
                .unwrap();
        }
        let data = &pending.data_to_sign()[0];
        let value = match case.signer {
            "rsa" => common::sign_rsa_pkcs1("signer-rsa", data),
            "rsa-pss" => common::sign_rsa_pss("signer-rsa", data),
            _ => common::sign_ecdsa("signer-ecdsa", data),
        };
        pending.complete(&[value]).unwrap()
    }

    fn augment(&self, signed: &[u8], id: &str, digest: DigestAlgorithm) -> Vec<u8> {
        let document = Document::open(signed).unwrap();
        let request = document
            .signature_time_stamp_request(id, digest, None, &mut common::FixedRng(0x52))
            .unwrap();
        document
            .add_signature_time_stamp(id, &tsa::token(&self.dir, &request))
            .unwrap()
    }

    fn detached_documents<'a>(
        files: &'a [Detached],
        names: &'a [String],
    ) -> Vec<DetachedDocument<'a>> {
        files
            .iter()
            .zip(names)
            .map(|(f, name)| DetachedDocument {
                uri: name,
                mime_type: f.mime,
                content: if f.by_digest {
                    DetachedContent::Digest(&[])
                } else {
                    DetachedContent::Bytes(&f.bytes)
                },
            })
            .collect()
    }

    /// Phase 1 of `case`, or the error that refuses it.
    fn pending(&self, case: &Case) -> Result<PendingSignature, rades::Error> {
        let o = case.options();
        let certificate = common::certificate(Self::signer_name(case));
        let signer = Signer {
            certificate: &certificate,
            algorithm: case.algorithm(),
            time: SigningTime::from_unix_seconds(case.time).unwrap(),
        };
        let options = case.rades_options();
        let form = match o.get("target") {
            Some(target) => Enveloped::Element(target),
            None if o.get("enveloped-form") == Some(&"open") => Enveloped::Open,
            None => Enveloped::Alone,
        };
        if let Some(of) = o.get("countersign-of") {
            let document = Document::open(&self.outputs[of])?;
            let id = document
                .signatures()
                .into_iter()
                .filter_map(|s| s.id)
                .last()
                .unwrap();
            return document.countersign(&id, signer, &options);
        }
        if let Some(of) = o.get("cosign-of") {
            let document = Document::open(&self.outputs[of])?;
            return match case.packaging {
                "enveloped" | "internally-detached" => document.sign(form, signer, &options),
                _ => {
                    let files = self.detached.get(of).cloned().unwrap_or_default();
                    let names = self.detached_names(of, &files);
                    let digests = self.digests(case.digest, &files);
                    let docs = with_digests(Self::detached_documents(&files, &names), &digests);
                    document.co_sign("signatures", &docs, signer, &options)
                }
            };
        }
        let input = self.inputs.get(case.input).cloned().unwrap_or_default();
        match case.packaging {
            "enveloping" if case.input.ends_with(".bin") => xades::sign_enveloping(
                Enveloping::Binary {
                    bytes: &input,
                    mime_type: "application/octet-stream",
                },
                signer,
                &options,
            ),
            "enveloping" => xades::sign_enveloping(Enveloping::Xml(&input), signer, &options),
            "detached" => {
                let names = self.detached_names(case.name, &case.detached);
                let digests = self.digests(case.digest, &case.detached);
                let docs = with_digests(Self::detached_documents(&case.detached, &names), &digests);
                xades::sign_detached(&docs, signer, &options)
            }
            _ => Document::open(&input)?.sign(form, signer, &options),
        }
    }

    fn detached_names(&self, name: &str, files: &[Detached]) -> Vec<String> {
        let origin = self.origin(name);
        files
            .iter()
            .enumerate()
            .map(|(i, f)| format!("{origin}.detached-{}.{}", i + 1, f.ext))
            .collect()
    }

    fn digests(&self, digest: DigestAlgorithm, files: &[Detached]) -> Vec<Vec<u8>> {
        files
            .iter()
            .map(|f| match digest {
                DigestAlgorithm::Sha256 => {
                    <sha2::Sha256 as sha2::Digest>::digest(&f.bytes).to_vec()
                }
                DigestAlgorithm::Sha384 => {
                    <sha2::Sha384 as sha2::Digest>::digest(&f.bytes).to_vec()
                }
                _ => <sha2::Sha512 as sha2::Digest>::digest(&f.bytes).to_vec(),
            })
            .collect()
    }

    fn origin(&self, name: &str) -> String {
        self.origins
            .get(name)
            .cloned()
            .unwrap_or_else(|| name.to_owned())
    }
}

fn with_digests<'a>(
    mut docs: Vec<DetachedDocument<'a>>,
    digests: &'a [Vec<u8>],
) -> Vec<DetachedDocument<'a>> {
    for (d, digest) in docs.iter_mut().zip(digests) {
        if matches!(d.content, DetachedContent::Digest(_)) {
            d.content = DetachedContent::Digest(digest);
        }
    }
    docs
}

fn main() {
    let dir: PathBuf = std::env::args().nth(1).expect("output directory").into();
    std::fs::create_dir_all(&dir).unwrap();
    let mut cases = Cases {
        dir,
        lines: vec![
            "name\tpackaging\tlevel\tsigner\tdigest\tc14n\ttime\tinput\toptions".to_owned(),
        ],
        outputs: HashMap::new(),
        detached: HashMap::new(),
        inputs: inputs::all().into_iter().collect(),
        origins: HashMap::new(),
    };
    for (name, bytes) in &cases.inputs {
        std::fs::write(cases.dir.join(name), bytes).unwrap();
    }
    for case in list::all() {
        cases.run(case);
    }
    for case in list::refused() {
        match cases.pending(&case) {
            Ok(_) => println!("NOT REFUSED {}", case.name),
            Err(e) => println!("refused  {}: {e}", case.name),
        }
    }
    std::fs::write(cases.dir.join("cases.tsv"), cases.lines.join("\n") + "\n").unwrap();
    println!("{} cases", cases.lines.len() - 1);
}

impl Cases {
    fn run(&mut self, case: Case) {
        let o = case.options();
        let chained = ["cosign-of", "countersign-of", "augment-of"]
            .iter()
            .find_map(|k| o.get(k).copied());
        if let Some(of) = chained {
            let origin = self.origin(of);
            self.origins.insert(case.name, origin.clone());
            if let Some(files) = self.detached.get(of).cloned() {
                self.detached.insert(case.name, files);
            }
        }
        let output = if let Some(of) = o.get("augment-of") {
            let document = Document::open(&self.outputs[of]).unwrap();
            let id = document
                .signatures()
                .into_iter()
                .filter(|s| !s.countersignature)
                .filter_map(|s| s.id)
                .last()
                .unwrap();
            self.augment(&self.outputs[of], &id, case.digest)
        } else {
            let pending = self
                .pending(&case)
                .unwrap_or_else(|e| panic!("{}: {e}", case.name));
            let id = pending.signature_id().to_owned();
            let signed = self.finish(&case, pending);
            let again = self.finish(&case, self.pending(&case).unwrap());
            assert_eq!(
                signed.len(),
                again.len(),
                "{} is not reproducible",
                case.name
            );
            if case.level == "T" {
                self.augment(&signed, &id, case.digest)
            } else {
                signed
            }
        };
        if !case.detached.is_empty() {
            for (i, f) in case.detached.iter().enumerate() {
                let path = self
                    .dir
                    .join(format!("{}.detached-{}.{}", case.name, i + 1, f.ext));
                std::fs::write(path, &f.bytes).unwrap();
            }
            self.detached.insert(case.name, case.detached.clone());
        }
        std::fs::write(self.dir.join(format!("{}.xml", case.name)), &output).unwrap();
        self.outputs.insert(case.name, output);
        let options = if case.options.is_empty() {
            "-".to_owned()
        } else {
            case.options.clone()
        };
        self.lines.push(
            [
                case.name,
                case.packaging,
                case.level,
                case.signer,
                digest_name(case.digest),
                case.c14n.uri(),
                &case.time.to_string(),
                if case.input.is_empty() {
                    "-"
                } else {
                    case.input
                },
                &options,
            ]
            .join("\t"),
        );
        println!("signed   {}", case.name);
    }
}
