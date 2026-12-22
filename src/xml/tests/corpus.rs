//! How many signatures of a DSS checkout have a value and every same-document reference that
//! match, through the engine's evaluation; `just dss-xades` runs it, and nothing of DSS is
//! committed.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use base64ct::{Base64, Encoding as _};
use der::Decode as _;
use der::asn1::UintRef;
use ecdsa::signature::hazmat::PrehashVerifier as _;
use rsa::{BoxedUint, Pkcs1v15Sign, Pss, PublicKey};
use sha2::Digest as _;

use crate::xml::DSIG;
use crate::xml::c14n::{Canonicalization, Method, NodeSet};
use crate::xml::transform::Unevaluable;
use crate::xml::{Document, NodeId};

/// DSS's XAdES test files, in a checkout.
const CORPUS: &str = "dss-xades/src/test/resources";
/// The signatures that match at the oracles' version; the build may raise it, never lower it.
const MATCHED_FLOOR: usize = 180;

#[derive(Clone, Copy)]
enum Hash {
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
}

impl Hash {
    fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "sha1" => Self::Sha1,
            "sha224" => Self::Sha224,
            "sha256" => Self::Sha256,
            "sha384" => Self::Sha384,
            "sha512" => Self::Sha512,
            _ => return None,
        })
    }

    fn from_digest_method(uri: &str) -> Option<Self> {
        [
            "http://www.w3.org/2000/09/xmldsig#",
            "http://www.w3.org/2001/04/xmlenc#",
            "http://www.w3.org/2001/04/xmldsig-more#",
        ]
        .iter()
        .find_map(|prefix| uri.strip_prefix(prefix))
        .and_then(Self::from_name)
    }

    fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha1 => sha1::Sha1::digest(data).to_vec(),
            Self::Sha224 => sha2::Sha224::digest(data).to_vec(),
            Self::Sha256 => sha2::Sha256::digest(data).to_vec(),
            Self::Sha384 => sha2::Sha384::digest(data).to_vec(),
            Self::Sha512 => sha2::Sha512::digest(data).to_vec(),
        }
    }

    /// The PKCS#1 v1.5 `DigestInfo` of `digest`.
    fn digest_info(self, digest: &[u8]) -> Vec<u8> {
        let oid: &[u8] = match self {
            Self::Sha1 => &[0x2b, 0x0e, 0x03, 0x02, 0x1a],
            Self::Sha224 => &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x04],
            Self::Sha256 => &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01],
            Self::Sha384 => &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02],
            Self::Sha512 => &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03],
        };
        let length = |n: usize| u8::try_from(n).expect("short");
        let algorithm_len = 2 + oid.len() + 2;
        let mut info = vec![
            0x30,
            length(2 + algorithm_len + 2 + digest.len()),
            0x30,
            length(algorithm_len),
            0x06,
            length(oid.len()),
        ];
        info.extend(oid);
        info.extend([0x05, 0x00, 0x04, length(digest.len())]);
        info.extend(digest);
        info
    }
}

#[derive(Clone, Copy)]
enum Scheme {
    Pkcs1,
    Pss,
    Ecdsa,
}

fn signature_method(uri: &str) -> Option<(Scheme, Hash)> {
    if uri == "http://www.w3.org/2000/09/xmldsig#rsa-sha1" {
        return Some((Scheme::Pkcs1, Hash::Sha1));
    }
    if let Some(name) = uri.strip_prefix("http://www.w3.org/2001/04/xmldsig-more#") {
        if let Some(hash) = name.strip_prefix("rsa-") {
            return Some((Scheme::Pkcs1, Hash::from_name(hash)?));
        }
        let hash = name.strip_prefix("ecdsa-")?;
        return Some((Scheme::Ecdsa, Hash::from_name(hash)?));
    }
    let hash = uri
        .strip_prefix("http://www.w3.org/2007/05/xmldsig-more#")?
        .strip_suffix("-rsa-MGF1")?;
    Some((Scheme::Pss, Hash::from_name(hash)?))
}

enum Key {
    Rsa(PublicKey),
    Ec(Vec<u8>),
    Unsupported(String),
}

impl Key {
    fn from_certificate(der: &[u8]) -> Option<Self> {
        let certificate = x509_cert::Certificate::from_der(der).ok()?;
        let spki = certificate.tbs_certificate().subject_public_key_info();
        let bits = spki.subject_public_key.raw_bytes();
        Some(match spki.algorithm.oid.to_string().as_str() {
            "1.2.840.113549.1.1.1" | "1.2.840.113549.1.1.10" => {
                let key = rsa::pkcs1::RsaPublicKey::<UintRef<'_>>::from_der(bits).ok()?;
                Self::Rsa(rsa_key(
                    key.modulus.as_bytes(),
                    key.public_exponent.as_bytes(),
                )?)
            }
            "1.2.840.10045.2.1" => {
                let curve = spki
                    .algorithm
                    .parameters
                    .as_ref()
                    .and_then(|p| p.decode_as::<der::asn1::ObjectIdentifier>().ok())
                    .map(|oid| oid.to_string())
                    .unwrap_or_default();
                match curve.as_str() {
                    "1.2.840.10045.3.1.7" | "1.3.132.0.34" | "1.3.132.0.35" => {
                        Self::Ec(bits.to_vec())
                    }
                    _ => Self::Unsupported(format!("curve {curve}")),
                }
            }
            other => Self::Unsupported(format!("key {other}")),
        })
    }

    fn verify(&self, scheme: Scheme, hash: Hash, data: &[u8], value: &[u8]) -> bool {
        let digest = hash.digest(data);
        match (self, scheme) {
            (Self::Rsa(key), Scheme::Pkcs1) => key
                .verify(
                    Pkcs1v15Sign::new_unprefixed(),
                    &hash.digest_info(&digest),
                    value,
                )
                .is_ok(),
            (Self::Rsa(key), Scheme::Pss) => match hash {
                Hash::Sha224 => key
                    .verify(Pss::<sha2::Sha224>::new(), &digest, value)
                    .is_ok(),
                Hash::Sha256 => key
                    .verify(Pss::<sha2::Sha256>::new(), &digest, value)
                    .is_ok(),
                Hash::Sha384 => key
                    .verify(Pss::<sha2::Sha384>::new(), &digest, value)
                    .is_ok(),
                Hash::Sha512 => key
                    .verify(Pss::<sha2::Sha512>::new(), &digest, value)
                    .is_ok(),
                Hash::Sha1 => false,
            },
            (Self::Ec(point), Scheme::Ecdsa) => {
                macro_rules! check {
                    ($curve:ident) => {
                        $curve::ecdsa::VerifyingKey::from_sec1_bytes(point).is_ok_and(|key| {
                            $curve::ecdsa::Signature::from_slice(value)
                                .is_ok_and(|s| key.verify_prehash(&digest, &s).is_ok())
                        })
                    };
                }
                match point.len() {
                    65 => check!(p256),
                    97 => check!(p384),
                    133 => check!(p521),
                    _ => false,
                }
            }
            _ => false,
        }
    }
}

/// Without the default 1024-bit floor: DSS has smaller keys.
fn rsa_key(modulus: &[u8], exponent: &[u8]) -> Option<PublicKey> {
    PublicKey::new_with_size_limits(
        BoxedUint::from_be_slice_vartime(modulus),
        BoxedUint::from_be_slice_vartime(exponent),
        0..=4096,
    )
    .ok()
}

fn base64(text: &str) -> Option<Vec<u8>> {
    let compact: String = text.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    Base64::decode_vec(&compact).ok()
}

fn keys(doc: &Document, signature: NodeId) -> Vec<Key> {
    let Some(info) = doc.child(signature, DSIG, "KeyInfo") else {
        return Vec::new();
    };
    let mut keys = Vec::new();
    let mut pending = vec![info];
    while let Some(node) = pending.pop() {
        pending.extend(doc.child_elements(node));
        if doc.is(node, DSIG, "X509Certificate") {
            keys.extend(base64(&doc.text_content(node)).and_then(|d| Key::from_certificate(&d)));
        } else if doc.is(node, DSIG, "RSAKeyValue") {
            let part = |local| base64(&doc.text_content(doc.child(node, DSIG, local)?));
            if let (Some(modulus), Some(exponent)) = (part("Modulus"), part("Exponent")) {
                keys.extend(rsa_key(&modulus, &exponent).map(Key::Rsa));
            }
        }
    }
    keys
}

fn algorithm(doc: &Document, node: Option<NodeId>) -> String {
    node.and_then(|n| doc.attribute(n, "Algorithm"))
        .unwrap_or_default()
        .to_owned()
}

fn canonicalization(doc: &Document, method: Option<NodeId>) -> Option<Canonicalization> {
    let mut c14n = Canonicalization::from_uri(&algorithm(doc, method))?;
    if c14n.method == Method::Exclusive {
        c14n.inclusive_prefixes = method
            .and_then(|m| {
                doc.child(
                    m,
                    "http://www.w3.org/2001/10/xml-exc-c14n#",
                    "InclusiveNamespaces",
                )
            })
            .and_then(|list| doc.attribute(list, "PrefixList"))
            .map(|list| list.split_ascii_whitespace().map(str::to_owned).collect())
            .unwrap_or_default();
    }
    Some(c14n)
}

/// Why a reference cannot be evaluated, without the identifiers or URIs of the file.
fn reason(error: &Unevaluable) -> String {
    match error {
        Unevaluable::UnknownTransform(uri) => format!("unknown transform {uri}"),
        Unevaluable::UnknownXPath { .. } => "unknown xpath".into(),
        Unevaluable::UnsupportedUri(_) => "unsupported reference uri".into(),
        Unevaluable::MissingId(_) => "no element has the identifier".into(),
        Unevaluable::RepeatedId(_) => "several elements have the identifier".into(),
        Unevaluable::External(_) => "external reference".into(),
        other => other.to_string(),
    }
}

/// Whether the value and every same-document reference of `signature` match, or why not.
fn check(doc: &Document, signature: NodeId) -> Result<(), String> {
    let info = doc
        .child(signature, DSIG, "SignedInfo")
        .ok_or("no SignedInfo")?;
    let method = doc.child(info, DSIG, "CanonicalizationMethod");
    let c14n = canonicalization(doc, method)
        .ok_or_else(|| format!("unknown canonicalization {}", algorithm(doc, method)))?;
    let method = algorithm(doc, doc.child(info, DSIG, "SignatureMethod"));
    let (scheme, hash) =
        signature_method(&method).ok_or_else(|| format!("unknown signature method {method}"))?;
    let keys = keys(doc, signature);
    if keys.is_empty() {
        return Err("no key".into());
    }
    let signed = doc.canonicalize(&NodeSet::subtree(info), &c14n);
    let value = doc
        .child(signature, DSIG, "SignatureValue")
        .and_then(|v| base64(&doc.text_content(v)))
        .unwrap_or_default();
    if !keys
        .iter()
        .any(|key| key.verify(scheme, hash, &signed, &value))
    {
        if let Some(Key::Unsupported(what)) = keys.first() {
            if keys.iter().all(|k| matches!(k, Key::Unsupported(_))) {
                return Err(format!("unsupported {what}"));
            }
        }
        return Err("value fails".into());
    }
    let mut failure = Ok(());
    for reference in doc.children_named(info, DSIG, "Reference") {
        let uri = doc.attribute(reference, "URI");
        if !uri.is_some_and(|u| u.is_empty() || u.starts_with('#')) {
            continue;
        }
        let digest_method = algorithm(doc, doc.child(reference, DSIG, "DigestMethod"));
        let hash = Hash::from_digest_method(&digest_method)
            .ok_or_else(|| format!("unknown digest method {digest_method}"))?;
        let expected = doc
            .child(reference, DSIG, "DigestValue")
            .and_then(|v| base64(&doc.text_content(v)));
        let outcome = match doc.reference_output(reference) {
            Err(error) => Err(format!("cannot evaluate: {}", reason(&error))),
            Ok(octets) if Some(hash.digest(&octets)) != expected => {
                Err("a reference digest fails".into())
            }
            Ok(_) => Ok(()),
        };
        failure = failure.and(outcome);
    }
    failure
}

fn files(dir: &Path, found: &mut BTreeSet<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files(&path, found);
        } else {
            found.insert(path);
        }
    }
}

fn is_markup(bytes: &[u8]) -> bool {
    bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes).first() == Some(&b'<')
}

#[test]
#[ignore = "needs a DSS checkout: `just dss-xades`"]
fn the_signatures_of_a_dss_checkout_match() {
    let input = std::env::var("RADES_DSS_XADES").expect("RADES_DSS_XADES: the DSS checkout");
    let mut paths = BTreeSet::new();
    files(&Path::new(&input).join(CORPUS), &mut paths);
    let mut seen = BTreeSet::new();
    let (mut found, mut matched) = (0, 0);
    let mut failures: BTreeMap<String, usize> = BTreeMap::new();
    for path in paths {
        let bytes = std::fs::read(&path).unwrap();
        if !is_markup(&bytes) || !seen.insert(sha2::Sha256::digest(&bytes)) {
            continue;
        }
        let Ok(doc) = Document::parse(&bytes) else {
            continue;
        };
        for signature in doc.elements().filter(|&e| doc.is(e, DSIG, "Signature")) {
            found += 1;
            match check(&doc, signature) {
                Ok(()) => matched += 1,
                Err(why) => *failures.entry(why).or_default() += 1,
            }
        }
    }
    println!("{matched} of {found} signatures match");
    for (why, n) in failures {
        println!("{n:5} do not match: {why}");
    }
    assert!(
        matched >= MATCHED_FLOOR,
        "only {matched} signatures match, the floor is {MATCHED_FLOOR}"
    );
}
