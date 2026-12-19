//! One signature of a JWS, as read.

use super::{
    Attributes, CertificateDigest, ClaimedTime, Commitment, Component, Defect, Place, PolicyId,
    PolicyStore, SignedData, TimeStamp,
};
use crate::SignatureAlgorithm;
use crate::json::{self, Value};

/// A signature of a JWS, with what rades understands of its headers and the bytes of the rest.
#[derive(Debug, Clone)]
pub struct Signature {
    pub(super) encoded_protected: String,
    pub(super) protected: Vec<u8>,
    pub(super) protected_value: Option<Value>,
    pub(super) unprotected: Option<(Vec<u8>, Value)>,
    pub(super) value: Vec<u8>,
    pub(super) extra: Vec<(String, Vec<u8>)>,
    pub(super) facts: Facts,
    pub(super) etsi_u: Vec<Component>,
    pub(super) time_stamps: Vec<TimeStamp>,
    pub(super) policy_store: Option<PolicyStore>,
    pub(super) countersignatures: Vec<Signature>,
    pub(super) defects: Vec<Defect>,
}

/// The typed headers.
#[derive(Debug, Clone, Default)]
pub(super) struct Facts {
    pub(super) alg: Option<String>,
    pub(super) certificates: Vec<Vec<u8>>,
    pub(super) x5t_s256: Option<Vec<u8>>,
    pub(super) x5t_o: Option<CertificateDigest>,
    pub(super) sig_x5ts: Vec<CertificateDigest>,
    pub(super) claimed_time: Option<ClaimedTime>,
    pub(super) signed_data: Option<SignedData>,
    pub(super) policy: Option<PolicyId>,
    pub(super) commitments: Vec<Commitment>,
    pub(super) place: Option<Place>,
    pub(super) attributes: Option<Attributes>,
    pub(super) content_time_stamp: Option<TimeStamp>,
    pub(super) b64: bool,
    pub(super) crit: Vec<String>,
}

impl Signature {
    /// `alg`, as written.
    #[must_use]
    pub fn alg(&self) -> Option<&str> {
        self.facts.alg.as_deref()
    }

    /// The algorithm `alg` names, if rades signs with it.
    #[must_use]
    pub fn algorithm(&self) -> Option<SignatureAlgorithm> {
        use crate::DigestAlgorithm::{Sha256, Sha384, Sha512};
        Some(match self.alg()? {
            "RS256" => SignatureAlgorithm::RsaPkcs1v15(Sha256),
            "RS384" => SignatureAlgorithm::RsaPkcs1v15(Sha384),
            "RS512" => SignatureAlgorithm::RsaPkcs1v15(Sha512),
            "PS256" => SignatureAlgorithm::RsaPss(Sha256),
            "PS384" => SignatureAlgorithm::RsaPss(Sha384),
            "PS512" => SignatureAlgorithm::RsaPss(Sha512),
            "ES256" => SignatureAlgorithm::Ecdsa(Sha256),
            "ES384" => SignatureAlgorithm::Ecdsa(Sha384),
            "ES512" => SignatureAlgorithm::Ecdsa(Sha512),
            "EdDSA" if self.signs_with_ed25519() => SignatureAlgorithm::Ed25519,
            _ => return None,
        })
    }

    fn signs_with_ed25519(&self) -> bool {
        let key = |der: &Vec<u8>| crate::Certificate::from_der(der).ok()?.public_key().ok();
        matches!(
            self.certificates().first().and_then(key),
            Some(crate::certificate::PublicKey::Ed25519)
        )
    }

    /// The DER certificates of `x5c`, the signer's first.
    #[must_use]
    pub fn certificates(&self) -> &[Vec<u8>] {
        &self.facts.certificates
    }

    /// `x5t#S256`, decoded.
    #[must_use]
    pub fn x5t_s256(&self) -> Option<&[u8]> {
        self.facts.x5t_s256.as_deref()
    }

    /// `x5t#o`.
    #[must_use]
    pub fn x5t_o(&self) -> Option<&CertificateDigest> {
        self.facts.x5t_o.as_ref()
    }

    /// `sigX5ts`.
    #[must_use]
    pub fn sig_x5ts(&self) -> &[CertificateDigest] {
        &self.facts.sig_x5ts
    }

    /// `iat`, or the V1.1.1 `sigT`; none when both are present.
    #[must_use]
    pub fn claimed_time(&self) -> Option<&ClaimedTime> {
        self.facts.claimed_time.as_ref()
    }

    /// `sigD`.
    #[must_use]
    pub fn signed_data(&self) -> Option<&SignedData> {
        self.facts.signed_data.as_ref()
    }

    /// `sigPId`.
    #[must_use]
    pub fn policy(&self) -> Option<&PolicyId> {
        self.facts.policy.as_ref()
    }

    /// `srCms`.
    #[must_use]
    pub fn commitments(&self) -> &[Commitment] {
        &self.facts.commitments
    }

    /// `sigPl`.
    #[must_use]
    pub fn place(&self) -> Option<&Place> {
        self.facts.place.as_ref()
    }

    /// `srAts`.
    #[must_use]
    pub fn attributes(&self) -> Option<&Attributes> {
        self.facts.attributes.as_ref()
    }

    /// `adoTst`.
    #[must_use]
    pub fn content_time_stamp(&self) -> Option<&TimeStamp> {
        self.facts.content_time_stamp.as_ref()
    }

    /// `sigPSt`, from `etsiU`.
    #[must_use]
    pub fn policy_store(&self) -> Option<&PolicyStore> {
        self.policy_store.as_ref()
    }

    /// `b64`; true when absent (RFC 7797).
    #[must_use]
    pub fn b64(&self) -> bool {
        self.facts.b64
    }

    /// The string entries of `crit`.
    #[must_use]
    pub fn crit(&self) -> &[String] {
        &self.facts.crit
    }

    /// The `sigTst` components of `etsiU`, in order.
    #[must_use]
    pub fn signature_time_stamps(&self) -> &[TimeStamp] {
        &self.time_stamps
    }

    /// The signatures of the `cSig` components of `etsiU`, in order.
    #[must_use]
    pub fn countersignatures(&self) -> &[Signature] {
        &self.countersignatures
    }

    /// Every element of `etsiU`, as found; empty when `etsiU` is absent or not an array.
    #[must_use]
    pub fn etsi_u(&self) -> &[Component] {
        &self.etsi_u
    }

    /// The JSON of the header named, protected or not.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&[u8]> {
        if let Some(value) = self.protected_value.as_ref().and_then(|p| p.get(name)) {
            return Some(value.raw(&self.protected));
        }
        let (text, value) = self.unprotected.as_ref()?;
        Some(value.get(name)?.raw(text))
    }

    /// The names of every header, protected first, as written.
    #[must_use]
    pub fn header_names(&self) -> Vec<&str> {
        let protected = self.protected_value.iter();
        let unprotected = self.unprotected.iter().map(|(_, v)| v);
        protected
            .chain(unprotected)
            .flat_map(|v| v.members().unwrap_or_default())
            .map(|m| m.name.as_str())
            .collect()
    }

    /// The protected header as found: base64url, empty when there is none.
    #[must_use]
    pub fn encoded_protected_header(&self) -> &str {
        &self.encoded_protected
    }

    /// The JSON of the protected header, empty when there is none.
    #[must_use]
    pub fn protected_header(&self) -> &[u8] {
        &self.protected
    }

    /// The JSON of the unprotected header.
    #[must_use]
    pub fn unprotected_header(&self) -> Option<&[u8]> {
        self.unprotected.as_ref().map(|(text, _)| text.as_slice())
    }

    /// The signature value, decoded.
    #[must_use]
    pub fn signature_value(&self) -> &[u8] {
        &self.value
    }

    /// Members of the signature's JSON object that RFC 7515 does not define, with their JSON.
    #[must_use]
    pub fn extra_members(&self) -> &[(String, Vec<u8>)] {
        &self.extra
    }

    /// What it breaks of TS 119 182-1; empty when nothing.
    #[must_use]
    pub fn defects(&self) -> &[Defect] {
        &self.defects
    }
}

pub(super) fn strings(value: &Value) -> Option<Vec<String>> {
    value
        .as_array()?
        .iter()
        .map(|v| v.as_str().map(str::to_owned))
        .collect()
}

pub(super) fn raws(text: &[u8], value: Option<&Value>) -> Option<Vec<Vec<u8>>> {
    match value {
        None => Some(Vec::new()),
        Some(v) => Some(v.as_array()?.iter().map(|e| e.raw(text).to_vec()).collect()),
    }
}

pub(super) fn base64url(value: &Value) -> Option<Vec<u8>> {
    json::base64url(value.as_str()?)
}
