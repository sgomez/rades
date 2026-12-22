//! The seed values of a signature field (ISO 32000-1, table 234) that its signer must meet.

use super::certification::{CertificationLevel, permission};
use crate::DigestAlgorithm;
use crate::pdf::{Dict, Object, PdfError, Reader, decode_text};

/// The `/Ff` bits that rades knows: `/Filter` to `/DigestMethod`.
const KNOWN: i64 = 0x7f;
const FILTER: i64 = 1;
const SUB_FILTER: i64 = 2;
const VERSION: i64 = 4;
const REASON: i64 = 8;
const LEGAL_ATTESTATION: i64 = 16;
const ADD_REV_INFO: i64 = 32;
const DIGEST_METHOD: i64 = 64;
/// The newest version of the seed value dictionary rades reads, that of PDF 1.7.
const SEED_VERSION: i64 = 2;

/// What the signature to make says, to be checked against the field's seed values.
pub(super) struct Signature<'s> {
    pub(super) digest: DigestAlgorithm,
    pub(super) reason: Option<&'s str>,
    pub(super) certification: Option<CertificationLevel>,
}

/// An error naming the first required seed value of `field` that `signature` does not meet.
///
/// An optional one is ignored. Without `signature`, what its options decide only has to be well
/// formed.
pub(super) fn check(
    reader: &Reader<'_>,
    field: &Dict,
    signature: Option<&Signature<'_>>,
) -> Result<(), PdfError> {
    let Some(seed) = reader.lookup(field, "SV")? else {
        return Ok(());
    };
    let Object::Dict(seed) = &*seed else {
        return Err(PdfError::InvalidEntry("/SV"));
    };
    let required = flags(reader, seed)?;
    if let Some(bit) = (8..63).find(|bit| required & !KNOWN & (1 << bit) != 0) {
        return Err(PdfError::SeedValueUnknown(format!("/Ff bit {}", bit + 1)));
    }
    let wanted = |flag: i64| required & flag != 0;
    if wanted(FILTER) {
        filter(reader, seed)?;
    }
    if wanted(SUB_FILTER) {
        sub_filter(reader, seed)?;
    }
    if wanted(VERSION) {
        version(reader, seed)?;
    }
    if wanted(REASON) {
        reason(reader, seed, signature)?;
    }
    if wanted(LEGAL_ATTESTATION) {
        legal_attestation(reader, seed)?;
    }
    if wanted(ADD_REV_INFO) {
        add_rev_info(reader, seed)?;
    }
    if wanted(DIGEST_METHOD) {
        digest_method(reader, seed, signature)?;
    }
    mdp(reader, seed, signature)?;
    subdictionaries(reader, seed)
}

fn flags(reader: &Reader<'_>, dict: &Dict) -> Result<i64, PdfError> {
    match reader.lookup(dict, "Ff")?.as_deref() {
        None => Ok(0),
        Some(Object::Int(flags)) => Ok(*flags),
        Some(_) => Err(PdfError::InvalidEntry("/Ff")),
    }
}

fn not_met(entry: &str) -> PdfError {
    PdfError::SeedValueNotMet(entry.to_owned())
}

fn names(reader: &Reader<'_>, seed: &Dict, key: &str) -> Result<Vec<Vec<u8>>, PdfError> {
    let Some(items) = reader.lookup(seed, key)? else {
        return Ok(Vec::new());
    };
    let Object::Array(items) = &*items else {
        return Err(PdfError::InvalidEntry("a seed value"));
    };
    let mut names = Vec::new();
    for item in items {
        match &*reader.follow(item)? {
            Object::Name(name) => names.push(name.clone()),
            _ => return Err(PdfError::InvalidEntry("a seed value")),
        }
    }
    Ok(names)
}

fn filter(reader: &Reader<'_>, seed: &Dict) -> Result<(), PdfError> {
    match reader.lookup(seed, "Filter")?.as_deref() {
        None => Ok(()),
        Some(Object::Name(name)) if name == b"Adobe.PPKLite" => Ok(()),
        Some(Object::Name(_)) => Err(not_met("/Filter")),
        Some(_) => Err(PdfError::InvalidEntry("/Filter")),
    }
}

fn sub_filter(reader: &Reader<'_>, seed: &Dict) -> Result<(), PdfError> {
    let allowed = names(reader, seed, "SubFilter")?;
    if allowed.is_empty() || allowed.iter().any(|name| name == b"ETSI.CAdES.detached") {
        return Ok(());
    }
    Err(not_met("/SubFilter"))
}

fn version(reader: &Reader<'_>, seed: &Dict) -> Result<(), PdfError> {
    match reader.lookup(seed, "V")?.as_deref() {
        None => Ok(()),
        Some(Object::Int(version)) if *version <= SEED_VERSION => Ok(()),
        Some(Object::Int(_) | Object::Real(_)) => Err(not_met("/V")),
        Some(_) => Err(PdfError::InvalidEntry("/V")),
    }
}

/// A single period means that the signature gives no reason.
fn reason(
    reader: &Reader<'_>,
    seed: &Dict,
    signature: Option<&Signature<'_>>,
) -> Result<(), PdfError> {
    let Some(items) = reader.lookup(seed, "Reason")? else {
        return Ok(());
    };
    let Object::Array(items) = &*items else {
        return Err(PdfError::InvalidEntry("/Reason"));
    };
    let mut allowed = Vec::new();
    for item in items {
        match &*reader.follow(item)? {
            Object::Str(text) => allowed.push(decode_text(text)),
            _ => return Err(PdfError::InvalidEntry("/Reason")),
        }
    }
    let Some(signature) = signature else {
        return Ok(());
    };
    let met = match (allowed.as_slice(), signature.reason) {
        ([], _) => true,
        ([only], None) => only == ".",
        (_, None) => false,
        (allowed, Some(reason)) => allowed.iter().any(|allowed| allowed == reason),
    };
    if met { Ok(()) } else { Err(not_met("/Reason")) }
}

/// rades never writes a `/Legal`.
fn legal_attestation(reader: &Reader<'_>, seed: &Dict) -> Result<(), PdfError> {
    match reader.lookup(seed, "LegalAttestation")?.as_deref() {
        None => Ok(()),
        Some(Object::Array(items)) if items.is_empty() => Ok(()),
        Some(Object::Array(_)) => Err(not_met("/LegalAttestation")),
        Some(_) => Err(PdfError::InvalidEntry("/LegalAttestation")),
    }
}

/// A signature of B-B has no revocation values.
fn add_rev_info(reader: &Reader<'_>, seed: &Dict) -> Result<(), PdfError> {
    match reader.lookup(seed, "AddRevInfo")?.as_deref() {
        None | Some(Object::Bool(false)) => Ok(()),
        Some(Object::Bool(true)) => Err(not_met("/AddRevInfo")),
        Some(_) => Err(PdfError::InvalidEntry("/AddRevInfo")),
    }
}

fn digest_method(
    reader: &Reader<'_>,
    seed: &Dict,
    signature: Option<&Signature<'_>>,
) -> Result<(), PdfError> {
    let allowed = names(reader, seed, "DigestMethod")?;
    let Some(signature) = signature else {
        return Ok(());
    };
    let name = match signature.digest {
        DigestAlgorithm::Sha1 => "SHA1",
        DigestAlgorithm::Sha256 => "SHA256",
        DigestAlgorithm::Sha384 => "SHA384",
        DigestAlgorithm::Sha512 => "SHA512",
        DigestAlgorithm::Sha3_256 => "SHA3-256",
        DigestAlgorithm::Sha3_384 => "SHA3-384",
        DigestAlgorithm::Sha3_512 => "SHA3-512",
    };
    if allowed.is_empty() || allowed.iter().any(|allowed| allowed == name.as_bytes()) {
        return Ok(());
    }
    Err(not_met("/DigestMethod"))
}

/// The `/MDP` has no flag: its `/P` is always required, with 0 for a signature that does not certify.
fn mdp(
    reader: &Reader<'_>,
    seed: &Dict,
    signature: Option<&Signature<'_>>,
) -> Result<(), PdfError> {
    let Some(dict) = reader.lookup(seed, "MDP")? else {
        return Ok(());
    };
    let Object::Dict(dict) = &*dict else {
        return Err(PdfError::InvalidEntry("/MDP"));
    };
    let given = signature
        .map(|signature| signature.certification.map_or(Ok(0), permission))
        .transpose()?;
    match reader.lookup(dict, "P")?.as_deref() {
        None => Ok(()),
        Some(Object::Int(wanted)) if given.is_none_or(|given| *wanted == given) => Ok(()),
        Some(Object::Int(_)) => Err(not_met("/MDP")),
        Some(_) => Err(PdfError::InvalidEntry("/P")),
    }
}

/// `/Cert` and `/TimeStamp` have flags of their own: rades checks no certificate and asks for no
/// time stamp from a server.
fn subdictionaries(reader: &Reader<'_>, seed: &Dict) -> Result<(), PdfError> {
    for (key, error) in [
        ("Cert", PdfError::SeedValueUnknown("/Cert".to_owned())),
        ("TimeStamp", not_met("/TimeStamp")),
    ] {
        let Some(dict) = reader.lookup(seed, key)? else {
            continue;
        };
        let Object::Dict(dict) = &*dict else {
            return Err(PdfError::InvalidEntry("a seed value"));
        };
        if flags(reader, dict)? != 0 {
            return Err(error);
        }
    }
    Ok(())
}
