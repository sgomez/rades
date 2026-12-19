//! The lines of `tests/jades/cases.tsv` signed by rades: each case is read as the oracle reads
//! it (`tests/jades/README.md`), so the line and the JWS cannot disagree.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use rades::cades::SignerPath;
use rades::jades::{self, Jws, Options, Payload, Reference, Serialization};
use rades::time_stamp::{TimeStampRequest, TimeStampToken};
use rades::{
    Certificate, CommitmentType, CommitmentTypeIndication, DataToSign, DigestAlgorithm,
    DocSpecification, ExplicitPolicy, ObjectIdentifier, PolicyDocument, PolicyHashAlgorithm,
    PolicyIdentifier, PolicyQualifier, SignatureAlgorithm, SignaturePolicyStore, SignatureValue,
    SignerAttributesV2, SignerLocation, SigningTime,
};

use super::{FixedRng, assert_golden, certificate, path, read};

pub const HEADER: &str =
    "name\tserialization\tlevel\tpackaging\tb64\tsigner\tdigest\ttime\tpayload\toptions";

/// A line of `cases.tsv`, the time aside.
pub struct Case {
    pub name: &'static str,
    pub serialization: &'static str,
    pub level: &'static str,
    pub packaging: &'static str,
    pub b64: bool,
    pub signer: &'static str,
    pub digest: &'static str,
    pub payload: &'static str,
    pub options: &'static str,
}

pub struct Payloaded {
    pub name: String,
    pub media_type: String,
    pub file: String,
}

impl Case {
    pub fn file(&self) -> String {
        let compact = self.serialization == "compact" && self.base().is_none();
        format!("{}{}", self.name, if compact { ".jws" } else { ".json" })
    }

    pub fn options(&self) -> Vec<(&'static str, &'static str)> {
        if self.options == "-" {
            return Vec::new();
        }
        self.options
            .split(',')
            .map(|o| o.split_once('=').unwrap_or((o, "")))
            .collect()
    }

    fn option(&self, key: &str) -> Option<&'static str> {
        self.options()
            .into_iter()
            .find(|(k, _)| *k == key)
            .map(|(_, v)| v)
    }

    fn all(&self, key: &str) -> Vec<&'static str> {
        self.options()
            .into_iter()
            .filter(|(k, _)| *k == key)
            .map(|(_, v)| v)
            .collect()
    }

    pub fn base(&self) -> Option<(&'static str, &'static str)> {
        ["cosign-of", "countersign-of", "augment-of"]
            .into_iter()
            .find_map(|key| self.option(key).map(|base| (key, base)))
    }

    pub fn payload(&self) -> Vec<Payloaded> {
        if self.payload == "-" {
            return Vec::new();
        }
        self.payload
            .split('|')
            .map(|item| {
                let parts: Vec<&str> = item.split(':').collect();
                Payloaded {
                    name: decode(parts[0]),
                    media_type: parts[1].to_owned(),
                    file: parts[2].to_owned(),
                }
            })
            .collect()
    }

    pub fn line(&self, time: u64) -> String {
        [
            self.name,
            self.serialization,
            self.level,
            self.packaging,
            if self.b64 { "true" } else { "false" },
            self.signer,
            self.digest,
            &time.to_string(),
            self.payload,
            self.options,
        ]
        .join("\t")
    }
}

fn decode(name: &str) -> String {
    name.replace("%7C", "|")
        .replace("%3A", ":")
        .replace("%09", "\t")
        .replace("%25", "%")
}

pub fn jades(file: &str) -> Vec<u8> {
    read(&format!("jades/{file}"))
}

fn digest(name: &str) -> DigestAlgorithm {
    match name {
        "SHA-256" => DigestAlgorithm::Sha256,
        "SHA-384" => DigestAlgorithm::Sha384,
        "SHA-512" => DigestAlgorithm::Sha512,
        other => panic!("no digest {other}"),
    }
}

fn serialization(name: &str) -> Serialization {
    match name {
        "compact" => Serialization::Compact,
        "flattened" => Serialization::Flattened,
        "general" => Serialization::General,
        other => panic!("no serialization {other}"),
    }
}

/// The key file of `signer` and the algorithm it signs with.
pub fn signer(case: &Case) -> (&'static str, SignatureAlgorithm) {
    let digest = digest(case.digest);
    match case.signer {
        "rsa" => ("signer-rsa", SignatureAlgorithm::RsaPkcs1v15(digest)),
        "rsa-pss" => ("signer-rsa", SignatureAlgorithm::RsaPss(digest)),
        "ecdsa" => ("signer-ecdsa", SignatureAlgorithm::Ecdsa(digest)),
        "ecdsa-p384" => ("signer-ecdsa-p384", SignatureAlgorithm::Ecdsa(digest)),
        "ecdsa-p521" => ("signer-ecdsa-p521", SignatureAlgorithm::Ecdsa(digest)),
        "ed25519" => ("signer-ed25519", SignatureAlgorithm::Ed25519),
        other => panic!("no signer {other}"),
    }
}

pub fn value(key: &str, data: &DataToSign) -> SignatureValue {
    match data.algorithm() {
        SignatureAlgorithm::RsaPkcs1v15(_) => super::sign_rsa_pkcs1(key, data),
        SignatureAlgorithm::RsaPss(_) => super::sign_rsa_pss(key, data),
        SignatureAlgorithm::Ed25519 => super::sign_ed25519(key, data),
        _ => super::sign_ecdsa(key, data),
    }
}

/// The token of `tests/tsa/<name>.tsr`, kept with its request; none while OpenSSL has not
/// answered it (`tests/tsa/README.md`).
pub fn token(name: &str, request: &TimeStampRequest) -> Option<TimeStampToken> {
    assert_golden(&format!("tsa/{name}.tsq"), request.as_bytes());
    let response = path(&format!("tsa/{name}.tsr"));
    if !response.exists() {
        eprintln!("tests/tsa/{name}.tsr is missing: run tests/pki/generate.sh");
        return None;
    }
    Some(request.check(&read(&format!("tsa/{name}.tsr"))).unwrap())
}

fn oid(text: &str) -> ObjectIdentifier {
    ObjectIdentifier::new_unwrap(text)
}

fn commitment(name: &str) -> CommitmentType {
    match name {
        "proof-of-origin" => CommitmentType::ProofOfOrigin,
        "proof-of-receipt" => CommitmentType::ProofOfReceipt,
        "proof-of-delivery" => CommitmentType::ProofOfDelivery,
        "proof-of-sender" => CommitmentType::ProofOfSender,
        "proof-of-approval" => CommitmentType::ProofOfApproval,
        "proof-of-creation" => CommitmentType::ProofOfCreation,
        other => panic!("no commitment {other}"),
    }
}

/// The options the line names, but the content time stamp.
pub fn options(case: &Case) -> Options {
    let mut options = Options::default().unencoded_payload(!case.b64);
    if case.packaging == "attached" {
        if let Some(p) = case.payload().first().filter(|p| p.media_type != "-") {
            options = options.content_type(&p.media_type);
        }
    }
    for (key, value) in case.options() {
        options = match key {
            "kid" => options.key_identifier(true),
            "x5t-o" => options.certificate_digest(digest(value)),
            "chain" => {
                options.certificate_chain([certificate("intermediate"), certificate("root")])
            }
            "commitment" => {
                options.commitment_type(CommitmentTypeIndication::new(commitment(value)))
            }
            "place" => {
                let (locality, country) = value.split_once('/').unwrap();
                options.signer_location(SignerLocation::new().locality(locality).country(country))
            }
            "policy" => {
                let identifier = match value.strip_prefix("urn:oid:") {
                    Some(o) => PolicyIdentifier::Oid(oid(o)),
                    None => PolicyIdentifier::Uri(value.to_owned()),
                };
                let hash = <base64ct::Base64 as base64ct::Encoding>::decode_vec(
                    case.option("policy-hash").unwrap(),
                )
                .unwrap();
                let mut policy = ExplicitPolicy::new(
                    identifier,
                    PolicyHashAlgorithm::Digest(DigestAlgorithm::Sha256),
                    hash,
                );
                if let Some(uri) = case.option("policy-uri") {
                    policy = policy.qualifier(PolicyQualifier::Spuri(uri.to_owned()));
                }
                options.signature_policy(policy)
            }
            "policy-store" => {
                let spec = case.option("policy-spec").unwrap();
                let spec = DocSpecification::Oid(oid(spec.strip_prefix("urn:oid:").unwrap()));
                let document = PolicyDocument::Encoded(jades(value));
                options.signature_policy_store(SignaturePolicyStore::new(spec, document))
            }
            _ => options,
        };
    }
    let roles = case.all("role");
    if !roles.is_empty() {
        options = options.signer_attributes(SignerAttributesV2::claimed_roles(roles));
    }
    options
}

/// The data objects of a detached case, in order.
pub fn detached(case: &Case) -> Vec<Vec<u8>> {
    case.payload().iter().map(|p| jades(&p.file)).collect()
}

/// The JWS of `case`, signed with the time `time`; none while a time stamp is missing.
pub fn sign(case: &Case, time: u64) -> Option<Vec<u8>> {
    let (key, algorithm) = signer(case);
    let certificate: Certificate = certificate(key);
    let time = SigningTime::from_unix_seconds(time).unwrap();
    let mut options = options(case);
    let contents = detached(case);
    let references: Vec<Reference> = case
        .payload()
        .iter()
        .zip(&contents)
        .map(|(p, content)| {
            let reference = match case.packaging {
                "object-id-by-uri" => Reference::by_uri(&p.name, content.clone()),
                _ => Reference::by_uri_hash(&p.name, content.clone()),
            };
            match p.media_type.as_str() {
                "-" => reference,
                media_type => reference.content_type(media_type),
            }
        })
        .collect();
    let payload = match case.packaging {
        "attached" => Payload::Attached(contents.first().map_or(&[][..], Vec::as_slice)),
        "detached" => Payload::Detached(contents.first().map_or(&[][..], Vec::as_slice)),
        _ => Payload::References(&references),
    };
    if case.option("content-time-stamp").is_some() {
        let request = jades::content_time_stamp_request(
            payload,
            &options,
            DigestAlgorithm::Sha256,
            None,
            &mut FixedRng(0x5a),
        )
        .unwrap();
        options =
            options.content_time_stamp(token(&format!("bt-jades-ct-{}", case.name), &request)?);
    }
    let pending = match case.base() {
        None => jades::sign(
            payload,
            serialization(case.serialization),
            &certificate,
            algorithm,
            time,
            &options,
        ),
        Some(("cosign-of", base)) => {
            let jws = Jws::open(&base_bytes(base)).unwrap();
            let detached: Vec<&[u8]> = if case.packaging == "attached" {
                Vec::new()
            } else {
                contents.iter().map(Vec::as_slice).collect()
            };
            jws.co_sign(&detached, &certificate, algorithm, time, &options)
        }
        Some(("countersign-of", base)) => {
            let jws = Jws::open(&base_bytes(base)).unwrap();
            let last = SignerPath::signer(jws.signatures().len() - 1);
            jws.countersign(&[last], &certificate, algorithm, time, &options)
        }
        Some(_) => return augment(case),
    }
    .unwrap_or_else(|e| panic!("{}: {e}", case.name));
    let values: Vec<SignatureValue> = pending
        .data_to_sign()
        .iter()
        .map(|data| value(key, data))
        .collect();
    Some(pending.complete(&values).unwrap())
}

/// The golden vector of the case named `name`, `.jws` or `.json`.
pub fn base_bytes(name: &str) -> Vec<u8> {
    let compact = path(&format!("jades/{name}.jws"));
    if compact.exists() {
        read(&format!("jades/{name}.jws"))
    } else {
        jades(&format!("{name}.json"))
    }
}

/// A `sigTst` in each signature of the base, a token of `bt-jades-<case>-<n>` each.
fn augment(case: &Case) -> Option<Vec<u8>> {
    let (_, base) = case.base()?;
    let mut bytes = base_bytes(base);
    let count = Jws::open(&bytes).unwrap().signatures().len();
    for signature in 0..count {
        let jws = Jws::open(&bytes).unwrap();
        let path = SignerPath::signer(signature);
        let request = jws
            .signature_time_stamp_request(&path, DigestAlgorithm::Sha256, None, &mut FixedRng(0x5b))
            .unwrap();
        let token = token(
            &format!("bt-jades-{}-{}", case.name, signature + 1),
            &request,
        )?;
        bytes = jws.add_signature_time_stamp(&path, &token).unwrap();
    }
    Some(bytes)
}

/// What `Dss.java` finds in a case's JWS: the indication of each signature, then of each
/// countersignature, and the detached content.
pub type Found = BTreeMap<&'static str, (Vec<&'static str>, Vec<&'static str>, Option<String>)>;

/// DSS's policy leaves `EdDSA` out: a sound Ed25519 signature is indeterminate.
fn indication(case: &Case) -> &'static str {
    if case.signer == "ed25519" {
        "INDETERMINATE"
    } else {
        "TOTAL_PASSED"
    }
}

/// The lines of a manifest for `cases`, which may start from those `found` already holds.
pub fn manifest(cases: &[Case], found: &mut Found) -> String {
    let mut out = String::new();
    for case in cases {
        let (mut signatures, mut countersignatures, content) = case
            .base()
            .map(|(_, base)| found[base].clone())
            .unwrap_or_default();
        match case.base() {
            Some(("augment-of", _)) => {}
            Some(("countersign-of", _)) => countersignatures.push(indication(case)),
            _ => signatures.push(indication(case)),
        }
        let files: Vec<String> = case.payload().into_iter().map(|p| p.file).collect();
        let countersigns = matches!(case.base(), Some(("countersign-of", _)));
        let own = (case.packaging != "attached" && !countersigns).then(|| files.join(","));
        let content = own.or(content);
        found.insert(
            case.name,
            (
                signatures.clone(),
                countersignatures.clone(),
                content.clone(),
            ),
        );
        let level = format!("JAdES-BASELINE-{}", case.level);
        let every: Vec<(&str, &str)> = signatures
            .iter()
            .map(|i| (*i, level.as_str()))
            .chain(countersignatures.iter().map(|i| (*i, "JAdES-BASELINE-B")))
            .collect();
        let (mut indications, mut levels) = ("TOTAL_PASSED".to_owned(), level.clone());
        if every.iter().all(|e| *e == ("TOTAL_PASSED", level.as_str())) {
            if every.len() > 1 {
                let _ = writeln!(out, "#dss-signatures {} {} 0", case.file(), every.len());
            }
        } else {
            indications = every.iter().map(|e| e.0).collect::<Vec<_>>().join(",");
            levels = every.iter().map(|e| e.1).collect::<Vec<_>>().join(",");
        }
        if case.option("content-time-stamp").is_some() {
            let _ = writeln!(out, "#dss-content-time-stamp {} intact", case.file());
        }
        let commitments: Vec<String> = case
            .all("commitment")
            .into_iter()
            .map(|c| commitment(c).uri().unwrap().to_owned())
            .collect();
        if !commitments.is_empty() {
            let _ = writeln!(
                out,
                "#dss-commitment {} {}",
                case.file(),
                commitments.join(",")
            );
        }
        let mut line = format!("{}\t{indications}\t{levels}", case.file());
        if let Some(content) = &content {
            let _ = write!(line, "\t{content}");
        }
        let _ = writeln!(out, "{line}");
        if case.packaging == "object-id-by-uri-hash" && !case.b64 && case.base().is_none() {
            let digests: Vec<String> = files
                .iter()
                .map(|f| format!("digest:{}:{f}", case.digest))
                .collect();
            let file = case.file();
            let _ = writeln!(
                out,
                "{file}\t{indications}\t{levels}\t{}",
                digests.join(",")
            );
        }
    }
    out
}
