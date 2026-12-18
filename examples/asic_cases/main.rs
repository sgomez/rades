//! Our own ASiC B-B and B-T cases, signed by rades: `cargo run --release --example asic_cases
//! <out>`. Writes the case directory of `examples/asic-trial.md`, starting from the DSS-made
//! containers of `<out>/foreign`. Needs `openssl` for the test TSA.

#![allow(
    missing_docs,
    clippy::must_use_candidate,
    clippy::case_sensitive_file_extension_comparisons,
    clippy::needless_pass_by_value
)]
#[path = "../../tests/common/mod.rs"]
mod common;
mod list;
mod tsa;

use std::collections::HashMap;
use std::path::PathBuf;

use rades::asic::{Container, DataObject, PendingSignature, SignatureKind};
use rades::cades::{self, Certificates, SignerPath};
use rades::time_stamp::TimeStampRequest;
use rades::{
    CommitmentType, CommitmentTypeIndication, DigestAlgorithm, ExplicitPolicy, ObjectIdentifier,
    PolicyHashAlgorithm, SignatureAlgorithm, SignerAttributesV2, SigningTime, xades,
};
use sha2::Digest as _;

pub const TIME: u64 = 1_792_584_000;
pub const POLICY_TEXT: &[u8] = b"rades asic test policy";

/// A data object of a case: its name in the container, MIME type and bytes.
#[derive(Clone)]
pub struct Data {
    pub name: String,
    pub mime: String,
    pub bytes: Vec<u8>,
}

/// One line of `cases.tsv`; `data` is filled in for a case that starts from a container.
pub struct Case {
    pub name: &'static str,
    pub form: &'static str,
    pub format: &'static str,
    pub level: &'static str,
    pub signer: &'static str,
    pub digest: DigestAlgorithm,
    pub time: u64,
    pub data: Vec<Data>,
    pub options: String,
}

struct Cases {
    dir: PathBuf,
    lines: Vec<String>,
    outputs: HashMap<String, Vec<u8>>,
    data: HashMap<String, Vec<Data>>,
}

fn digest_name(d: DigestAlgorithm) -> &'static str {
    match d {
        DigestAlgorithm::Sha256 => "SHA-256",
        DigestAlgorithm::Sha384 => "SHA-384",
        _ => "SHA-512",
    }
}

fn digest(algorithm: DigestAlgorithm, bytes: &[u8]) -> Vec<u8> {
    match algorithm {
        DigestAlgorithm::Sha256 => sha2::Sha256::digest(bytes).to_vec(),
        DigestAlgorithm::Sha384 => sha2::Sha384::digest(bytes).to_vec(),
        _ => sha2::Sha512::digest(bytes).to_vec(),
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

fn encode(name: &str) -> String {
    name.replace('%', "%25")
        .replace('|', "%7C")
        .replace(':', "%3A")
        .replace('\t', "%09")
}

fn decode(name: &str) -> String {
    let bytes = name.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            out.push(u8::from_str_radix(&name[i + 1..i + 3], 16).unwrap());
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).unwrap()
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
            _ => SignatureAlgorithm::Ecdsa(self.digest),
        }
    }

    fn signer_name(&self) -> &'static str {
        if self.signer == "ecdsa" {
            "signer-ecdsa"
        } else {
            "signer-rsa"
        }
    }

    fn time(&self) -> SigningTime {
        SigningTime::from_unix_seconds(self.time).unwrap()
    }

    fn policy(&self) -> Option<ExplicitPolicy> {
        self.options().get("policy").map(|oid| {
            ExplicitPolicy::new(
                ObjectIdentifier::new_unwrap(oid),
                PolicyHashAlgorithm::Digest(DigestAlgorithm::Sha256),
                sha2::Sha256::digest(POLICY_TEXT).to_vec(),
            )
        })
    }

    fn commitment(&self) -> Option<CommitmentTypeIndication> {
        self.options().get("commitment").map(|c| {
            CommitmentTypeIndication::new(match *c {
                "proof-of-origin" => CommitmentType::ProofOfOrigin,
                "proof-of-receipt" => CommitmentType::ProofOfReceipt,
                "proof-of-delivery" => CommitmentType::ProofOfDelivery,
                "proof-of-sender" => CommitmentType::ProofOfSender,
                "proof-of-approval" => CommitmentType::ProofOfApproval,
                _ => CommitmentType::ProofOfCreation,
            })
        })
    }

    fn role(&self) -> Option<SignerAttributesV2> {
        self.options()
            .get("role")
            .map(|role| SignerAttributesV2::claimed_roles([*role]))
    }

    fn xades_options(&self) -> xades::Options {
        let mut options = xades::Options::default();
        if let Some(policy) = self.policy() {
            options = options.signature_policy(policy);
        }
        if let Some(commitment) = self.commitment() {
            options = options.commitment_type(commitment);
        }
        if let Some(role) = self.role() {
            options = options.signer_attributes(role);
        }
        options
    }

    /// DSS embeds the intermediate in every CAdES signature it makes, and the `mime-type`.
    fn cades_options(&self, mime_type: &str) -> cades::Options {
        let mut options = cades::Options::default()
            .certificates(Certificates::Chain(vec![common::certificate(
                "intermediate",
            )]))
            .mime_type(mime_type);
        if let Some(policy) = self.policy() {
            options = options.signature_policy(policy);
        }
        if let Some(commitment) = self.commitment() {
            options = options.commitment_type(commitment);
        }
        if let Some(role) = self.role() {
            options = options.signer_attributes(role);
        }
        options
    }
}

/// Every signer of every CAdES or XAdES signature file: the file, its position and its value.
fn signers(bytes: &[u8]) -> Vec<(String, usize, Vec<u8>)> {
    let container = Container::open(bytes).unwrap();
    let mut found = Vec::new();
    for file in container.signature_files() {
        match file.kind() {
            SignatureKind::Cades => {
                for (i, s) in file.cades().unwrap().signers().iter().enumerate() {
                    found.push((file.name().to_owned(), i, s.signature_value().to_vec()));
                }
            }
            SignatureKind::Xades => {
                for (i, s) in file.xades().unwrap().signatures().iter().enumerate() {
                    let value = s.signature_value().unwrap_or_default().to_vec();
                    found.push((file.name().to_owned(), i, value));
                }
            }
            _ => {}
        }
    }
    found
}

impl Cases {
    fn token(&self, request: &TimeStampRequest) -> rades::time_stamp::TimeStampToken {
        tsa::token(&self.dir, request)
    }

    /// `bytes` with a signature time stamp on every signer whose value is not in `old`.
    fn stamp(&self, mut bytes: Vec<u8>, old: &[Vec<u8>], algorithm: DigestAlgorithm) -> Vec<u8> {
        let targets: Vec<Vec<u8>> = signers(&bytes)
            .into_iter()
            .map(|(_, _, v)| v)
            .filter(|v| !old.contains(v))
            .collect();
        for value in targets {
            // A CAdES SET OF SignerInfo is sorted again on every rewrite: find the signer anew.
            let (file, index, _) = signers(&bytes)
                .into_iter()
                .find(|(_, _, v)| *v == value)
                .unwrap();
            let container = Container::open(&bytes).unwrap();
            let path = SignerPath::signer(index);
            let request = container
                .signature_time_stamp_request(
                    &file,
                    &path,
                    algorithm,
                    None,
                    &mut common::FixedRng(0x52),
                )
                .unwrap();
            bytes = container
                .add_signature_time_stamp(&file, &path, &self.token(&request))
                .unwrap();
        }
        bytes
    }

    fn finish(&self, case: &Case, mut pending: PendingSignature) -> Vec<u8> {
        if case.format == "XAdES" && case.options().contains_key("content-time-stamp") {
            let request = pending
                .content_time_stamp_request(case.digest, None, &mut common::FixedRng(0x51))
                .unwrap();
            pending = pending.content_time_stamp(&self.token(&request)).unwrap();
        }
        let values: Vec<_> = pending
            .data_to_sign()
            .iter()
            .map(|data| match case.signer {
                "rsa" => common::sign_rsa_pkcs1("signer-rsa", data),
                _ => common::sign_ecdsa("signer-ecdsa", data),
            })
            .collect();
        pending.complete(&values).unwrap()
    }

    /// Phase 1 of `case` over `start`, or a new container of `data`.
    fn pending(
        &self,
        case: &Case,
        start: Option<&[u8]>,
        data: &[Data],
    ) -> Result<PendingSignature, rades::Error> {
        let certificate = common::certificate(case.signer_name());
        let objects = || {
            data.iter()
                .map(|d| DataObject::new(d.name.clone(), d.mime.clone(), d.bytes.clone()))
                .collect::<Vec<_>>()
        };
        let mut container = match (start, case.form) {
            (Some(bytes), _) => Container::open(bytes)?,
            (None, "S") => Container::new_s(objects().remove(0))?,
            (None, _) => Container::new_e(objects())?,
        };
        let file = |kind| {
            container
                .signature_files()
                .iter()
                .find(|f| f.kind() == kind)
                .map(|f| f.name().to_owned())
        };
        match (case.form, case.format) {
            ("S", "CAdES") => {
                let mut options = case.cades_options(&data[0].mime);
                if case.options().contains_key("content-time-stamp") {
                    let request = TimeStampRequest::new(
                        case.digest,
                        &digest(case.digest, &data[0].bytes),
                        None,
                        &mut common::FixedRng(0x51),
                    )?;
                    options = options.content_time_stamp(self.token(&request));
                }
                match file(SignatureKind::Cades) {
                    Some(file) => container.co_sign_cades(
                        &file,
                        &certificate,
                        case.algorithm(),
                        case.time(),
                        &options,
                    ),
                    None => {
                        container.sign_cades(&certificate, case.algorithm(), case.time(), &options)
                    }
                }
            }
            ("S", _) => match file(SignatureKind::Xades) {
                Some(file) => container.co_sign_xades(
                    &file,
                    &certificate,
                    case.algorithm(),
                    case.time(),
                    &case.xades_options(),
                ),
                None => container.sign_xades(
                    &[&data[0].name],
                    &certificate,
                    case.algorithm(),
                    case.time(),
                    &case.xades_options(),
                ),
            },
            _ => {
                if case.options().contains_key("add-data") {
                    let names: Vec<String> = container
                        .data_objects()
                        .iter()
                        .map(|o| o.name().to_owned())
                        .collect();
                    let missing = objects()
                        .into_iter()
                        .zip(data)
                        .filter(|(_, d)| !names.contains(&d.name))
                        .map(|(o, _)| o)
                        .collect();
                    container.add_data_objects(missing)?;
                }
                let names: Vec<&str> = data.iter().map(|d| d.name.as_str()).collect();
                container.sign_xades(
                    &names,
                    &certificate,
                    case.algorithm(),
                    case.time(),
                    &case.xades_options(),
                )
            }
        }
    }

    /// The container `case` starts from, and the data objects of its line.
    fn start(&self, case: &Case) -> (Option<Vec<u8>>, Vec<Data>) {
        let o = case.options();
        if let Some(file) = o.get("foreign") {
            let foreign = self.dir.join("foreign");
            let tsv = std::fs::read_to_string(foreign.join("foreign.tsv")).unwrap();
            let line = tsv
                .lines()
                .find(|l| l.split('\t').next() == Some(file))
                .unwrap_or_else(|| panic!("{file} is not in foreign.tsv"));
            let column = line.split('\t').nth(3).unwrap();
            let mut data: Vec<Data> = column
                .split('|')
                .map(|item| {
                    let parts: Vec<&str> = item.split(':').collect();
                    Data {
                        name: decode(parts[0]),
                        mime: parts[1].to_owned(),
                        bytes: std::fs::read(foreign.join(parts[2])).unwrap(),
                    }
                })
                .collect();
            if o.contains_key("add-data") {
                data.extend(case.data.iter().cloned());
            }
            return (Some(std::fs::read(foreign.join(file)).unwrap()), data);
        }
        let Some(of) = o.get("augment-of").or_else(|| o.get("cosign-of")) else {
            return (None, case.data.clone());
        };
        let mut data = self.data[*of].clone();
        if o.contains_key("add-data") {
            data.extend(case.data.iter().cloned());
        }
        (Some(self.outputs[*of].clone()), data)
    }

    fn run(&mut self, case: Case) {
        let o = case.options();
        let (start, data) = self.start(&case);
        let old: Vec<Vec<u8>> = start
            .as_deref()
            .map(|b| signers(b).into_iter().map(|(_, _, v)| v).collect())
            .unwrap_or_default();
        let output = if o.contains_key("augment-of") {
            self.stamp(start.unwrap(), &[], case.digest)
        } else {
            let pending = self
                .pending(&case, start.as_deref(), &data)
                .unwrap_or_else(|e| panic!("{}: {e}", case.name));
            let signed = self.finish(&case, pending);
            if !o.contains_key("content-time-stamp") {
                let again =
                    self.finish(&case, self.pending(&case, start.as_deref(), &data).unwrap());
                assert_eq!(signed, again, "{} is not reproducible", case.name);
            }
            if case.level == "T" {
                self.stamp(signed, &old, case.digest)
            } else {
                signed
            }
        };
        let extension = if case.form == "S" { "asics" } else { "asice" };
        let mut column = Vec::new();
        for (i, d) in data.iter().enumerate() {
            let file = format!("{}.data-{}", case.name, i + 1);
            std::fs::write(self.dir.join(&file), &d.bytes).unwrap();
            column.push(format!("{}:{}:{file}", encode(&d.name), d.mime));
        }
        std::fs::write(self.dir.join(format!("{}.{extension}", case.name)), &output).unwrap();
        self.outputs.insert(case.name.to_owned(), output);
        self.data.insert(case.name.to_owned(), data);
        let options = if case.options.is_empty() {
            "-".to_owned()
        } else {
            case.options.clone()
        };
        self.lines.push(
            [
                case.name,
                case.form,
                case.format,
                case.level,
                case.signer,
                digest_name(case.digest),
                &case.time.to_string(),
                &column.join("|"),
                &options,
            ]
            .join("\t"),
        );
        println!("signed   {}", case.name);
    }
}

fn main() {
    let dir: PathBuf = std::env::args().nth(1).expect("output directory").into();
    std::fs::create_dir_all(&dir).unwrap();
    let mut cases = Cases {
        dir,
        lines: vec!["name\tform\tformat\tlevel\tsigner\tdigest\ttime\tdata\toptions".to_owned()],
        outputs: HashMap::new(),
        data: HashMap::new(),
    };
    for case in list::all() {
        cases.run(case);
    }
    for case in list::refused() {
        let (start, data) = cases.start(&case);
        match cases.pending(&case, start.as_deref(), &data) {
            Ok(_) => println!("NOT REFUSED {}", case.name),
            Err(e) => println!("refused  {}: {e}", case.name),
        }
    }
    std::fs::write(cases.dir.join("cases.tsv"), cases.lines.join("\n") + "\n").unwrap();
    println!("{} cases", cases.lines.len() - 1);
}
