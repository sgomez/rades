//! The signatures of a JWS as written: raw header members and `etsiU` components, and typed
//! facts where rades understands them.

use base64ct::{Base64, Base64UrlUnpadded, Encoding as _};

mod policy;

use super::open::base64url;
use super::{Defect, PostalAddress, SigD};
use crate::json::{self, Kind, Value};
use crate::time_stamp::TimeStampToken;
use crate::{
    Certificate, CommitmentType, CommitmentTypeIndication, DigestAlgorithm, Error,
    SignatureAlgorithm, SignerAttributesV2, SigningTime,
};

/// Header parameters `crit` may name: those of RFC 7515, RFC 7797 and RFC 7519 that rades knows,
/// and those of TS 119 182-1.
const UNDERSTOOD: &[&str] = &[
    "alg", "jku", "jwk", "kid", "x5u", "x5c", "x5t", "x5t#S256", "typ", "cty", "crit", "b64",
    "exp", "nbf", "iat", "sigT", "x5t#o", "sigX5ts", "srCms", "sigPl", "srAts", "adoTst", "sigPId",
    "sigPSt", "sigD", "etsiU",
];

/// A JOSE header object: its JSON text, and that text read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Header {
    text: Vec<u8>,
    value: Value,
}

impl Header {
    pub(super) fn parse(text: Vec<u8>) -> Result<Self, Error> {
        let value = json::parse(&text)?;
        if value.as_object().is_none() {
            return Err(Error::MalformedJws {
                reason: "header is not a json object",
            });
        }
        Ok(Self { text, value })
    }

    fn members(&self) -> &[(String, Value)] {
        self.value.as_object().unwrap_or_default()
    }

    fn raw(&self, value: &Value) -> &[u8] {
        &self.text[value.span.clone()]
    }
}

/// How an `etsiU` component is written (TS 119 182-1, section 5.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Encoding {
    /// The base64url of its JSON.
    Base64Url,
    /// Its JSON in clear, as TS 119 182-1 V1.1.1 allowed.
    Clear,
}

/// An element of `etsiU`: one unsigned property.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Component {
    encoding: Encoding,
    json: Vec<u8>,
    name: Option<String>,
}

impl Component {
    /// How the component is written.
    #[must_use]
    pub fn encoding(&self) -> Encoding {
        self.encoding
    }

    /// Its JSON text, decoded from base64url when it is so written.
    #[must_use]
    pub fn json(&self) -> &[u8] {
        &self.json
    }

    /// The name of its one member, such as `sigTst`.
    #[must_use]
    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }
}

/// The time the signer claims to sign at, and the header parameter that carries it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimedTime {
    /// `iat`, a `NumericDate`, as TS 119 182-1 V1.2.1 writes it.
    Iat(SigningTime),
    /// `sigT`, an RFC 3339 date, as TS 119 182-1 V1.1.1 wrote it.
    SigT(SigningTime),
}

impl ClaimedTime {
    /// The time, whichever parameter carries it.
    #[must_use]
    pub fn time(self) -> SigningTime {
        match self {
            Self::Iat(time) | Self::SigT(time) => time,
        }
    }
}

/// A digest of a certificate, as `x5t#o` and `sigX5ts` hold it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateDigest {
    digest_method: String,
    digest: Vec<u8>,
}

impl CertificateDigest {
    /// The `digAlg` URI.
    #[must_use]
    pub fn digest_method(&self) -> &str {
        &self.digest_method
    }

    /// The `digVal`, read in base64 or base64url.
    #[must_use]
    pub fn digest(&self) -> &[u8] {
        &self.digest
    }
}

/// One signature of a JWS, as written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
    protected: Option<Header>,
    unprotected: Option<Header>,
    value: Vec<u8>,
    components: Vec<Component>,
    certificates: Vec<Certificate>,
    defects: Vec<Defect>,
    countersignatures: Vec<Signature>,
}

impl Signature {
    pub(super) fn new(
        protected: Option<&str>,
        unprotected: Option<Header>,
        value: &str,
    ) -> Result<Self, Error> {
        let protected = protected
            .map(|text| Header::parse(base64url(text, "protected")?))
            .transpose()?;
        let value = base64url(value, "signature")?;
        if let (Some(protected), Some(unprotected)) = (&protected, &unprotected) {
            if let Some((name, _)) = unprotected
                .members()
                .iter()
                .find(|(name, _)| protected.value.get(name).is_some())
            {
                return Err(Error::RepeatedHeaderParameter { name: name.clone() });
            }
        }
        let mut signature = Self {
            protected,
            unprotected,
            value,
            components: Vec::new(),
            certificates: Vec::new(),
            defects: Vec::new(),
            countersignatures: Vec::new(),
        };
        if let Some(names) = signature.get("crit").and_then(Value::as_array) {
            if let Some(name) = names
                .iter()
                .filter_map(Value::as_str)
                .find(|name| !UNDERSTOOD.contains(name))
            {
                return Err(Error::UnknownCritical {
                    name: name.to_owned(),
                });
            }
        }
        signature.components = signature.read_components()?;
        signature.countersignatures = signature
            .components
            .iter()
            .filter(|component| component.name() == Some("cSig"))
            .map(|component| super::open::countersignature(&component.json))
            .collect::<Result<_, _>>()?;
        signature.certificates = signature.read_certificates();
        signature.defects = super::defect::find(
            signature.protected.as_ref().map(|header| &header.value),
            signature.unprotected.as_ref().map(|header| &header.value),
        );
        Ok(signature)
    }

    fn headers(&self) -> impl Iterator<Item = &Header> {
        self.protected.iter().chain(&self.unprotected)
    }

    pub(super) fn get(&self, name: &str) -> Option<&Value> {
        self.headers().find_map(|header| header.value.get(name))
    }

    /// Whether the protected header has the parameter `name`.
    pub(super) fn is_signed(&self, name: &str) -> bool {
        let protected = self.protected.as_ref();
        protected.is_some_and(|header| header.value.get(name).is_some())
    }

    fn get_str(&self, name: &str) -> Option<&str> {
        self.get(name)?.as_str()
    }

    fn read_components(&self) -> Result<Vec<Component>, Error> {
        let Some(header) = self.headers().find(|h| h.value.get("etsiU").is_some()) else {
            return Ok(Vec::new());
        };
        let Some(elements) = header.value.get("etsiU").and_then(Value::as_array) else {
            return Ok(Vec::new());
        };
        elements
            .iter()
            .map(|element| {
                let (encoding, json) = match &element.kind {
                    Kind::String(text) => {
                        (Encoding::Base64Url, base64url(text, "etsiU component")?)
                    }
                    Kind::Object(_) => (Encoding::Clear, header.raw(element).to_vec()),
                    _ => {
                        return Err(Error::MalformedJws {
                            reason: "etsiU component is neither a string nor an object",
                        });
                    }
                };
                let value = json::parse(&json)?;
                let name = match value.as_object() {
                    Some([(name, _)]) => Some(name.clone()),
                    _ => None,
                };
                Ok(Component {
                    encoding,
                    json,
                    name,
                })
            })
            .collect()
    }

    fn read_certificates(&self) -> Vec<Certificate> {
        let Some(entries) = self.get("x5c").and_then(Value::as_array) else {
            return Vec::new();
        };
        entries
            .iter()
            .map(|entry| {
                let der = Base64::decode_vec(entry.as_str()?).ok()?;
                Certificate::from_der(&der).ok()
            })
            .collect::<Option<_>>()
            .unwrap_or_default()
    }

    /// `b64`, true unless the protected header sets it false (RFC 7797).
    pub(super) fn b64(&self) -> bool {
        self.protected
            .as_ref()
            .and_then(|header| header.value.get("b64"))
            .is_none_or(|value| value.kind != Kind::Bool(false))
    }

    /// The JSON text of the protected header, decoded; empty when there is none.
    #[must_use]
    pub fn protected_header(&self) -> &[u8] {
        self.protected.as_ref().map_or(&[], |header| &header.text)
    }

    /// The JSON text of the unprotected header, `header`.
    #[must_use]
    pub fn unprotected_header(&self) -> Option<&[u8]> {
        self.unprotected.as_ref().map(|header| &header.text[..])
    }

    /// The JSON text of the value of the header parameter `name`, in either header.
    #[must_use]
    pub fn header_member(&self, name: &str) -> Option<&[u8]> {
        self.headers()
            .find_map(|header| Some(header.raw(header.value.get(name)?)))
    }

    /// The `etsiU` components, in their order; empty when `etsiU` is absent or not an array.
    #[must_use]
    pub fn components(&self) -> &[Component] {
        &self.components
    }

    /// The countersignatures of its `cSig` components, in their order.
    #[must_use]
    pub fn countersignatures(&self) -> &[Signature] {
        &self.countersignatures
    }

    /// What the signature breaks of TS 119 182-1, in the order found; empty when conformant.
    #[must_use]
    pub fn defects(&self) -> &[Defect] {
        &self.defects
    }

    /// The signature value, decoded from base64url.
    #[must_use]
    pub fn signature_value(&self) -> &[u8] {
        &self.value
    }

    /// `alg`, as written.
    #[must_use]
    pub fn alg(&self) -> Option<&str> {
        self.get_str("alg")
    }

    /// The algorithm `alg` names, if rades signs with it.
    #[must_use]
    pub fn algorithm(&self) -> Option<SignatureAlgorithm> {
        use DigestAlgorithm::{Sha256, Sha384, Sha512};
        use SignatureAlgorithm::{Ecdsa, RsaPkcs1v15, RsaPss};
        Some(match self.alg()? {
            "RS256" => RsaPkcs1v15(Sha256),
            "RS384" => RsaPkcs1v15(Sha384),
            "RS512" => RsaPkcs1v15(Sha512),
            "PS256" => RsaPss(Sha256),
            "PS384" => RsaPss(Sha384),
            "PS512" => RsaPss(Sha512),
            "ES256" => Ecdsa(Sha256),
            "ES384" => Ecdsa(Sha384),
            "ES512" => Ecdsa(Sha512),
            "EdDSA" | "Ed25519" => SignatureAlgorithm::Ed25519,
            _ => return None,
        })
    }

    /// The certificates of `x5c`, the signer's first; empty if any is not one.
    #[must_use]
    pub fn certificates(&self) -> &[Certificate] {
        &self.certificates
    }

    /// The SHA-256 digest of the signer's certificate in `x5t#S256`.
    #[must_use]
    pub fn x5t_s256(&self) -> Option<Vec<u8>> {
        Base64UrlUnpadded::decode_vec(self.get_str("x5t#S256")?).ok()
    }

    /// The digest of the signer's certificate in `x5t#o`.
    #[must_use]
    pub fn x5t_o(&self) -> Option<CertificateDigest> {
        certificate_digest(self.get("x5t#o")?)
    }

    /// The digests of `sigX5ts`; empty if any is not one.
    #[must_use]
    pub fn sig_x5ts(&self) -> Vec<CertificateDigest> {
        self.get("sigX5ts")
            .and_then(Value::as_array)
            .and_then(|digests| digests.iter().map(certificate_digest).collect())
            .unwrap_or_default()
    }

    /// The commitment types of `srCms` as the shared type; empty if any entry has qualifiers or
    /// no identifier that converts, so that none is dropped. `desc` and `docs` are not kept; the
    /// raw member has them.
    #[must_use]
    pub fn commitments(&self) -> Vec<CommitmentTypeIndication> {
        self.get("srCms")
            .and_then(Value::as_array)
            .and_then(|entries| entries.iter().map(commitment).collect())
            .unwrap_or_default()
    }

    /// The roles of `srAts` as the shared type; `None` if the member is absent or holds signed
    /// assertions, an `otherAttrCert` or another media type than text, so that none is dropped.
    /// The raw member has them.
    #[must_use]
    pub fn signer_attributes(&self) -> Option<SignerAttributesV2> {
        super::attributes::read(self.get("srAts")?)
    }

    /// The tokens of `adoTst`; empty if any entry is not a token rades reads, so that none is
    /// dropped. The raw member has the rest.
    #[must_use]
    pub fn content_time_stamps(&self) -> Vec<TimeStampToken> {
        self.get("adoTst")
            .and_then(|container| container.get("tstTokens"))
            .and_then(Value::as_array)
            .and_then(|entries| entries.iter().map(time_stamp_token).collect())
            .unwrap_or_default()
    }

    /// The tokens of the `sigTst` components, in their order; none if any is not a token rades
    /// reads, so that none is dropped. The raw components have them.
    #[must_use]
    pub fn signature_time_stamps(&self) -> Vec<TimeStampToken> {
        self.components
            .iter()
            .filter(|component| component.name() == Some("sigTst"))
            .map(|component| {
                let container = json::parse(&component.json).ok()?;
                let entries = container.get("sigTst")?.get("tstTokens")?.as_array()?;
                entries
                    .iter()
                    .map(time_stamp_token)
                    .collect::<Option<Vec<_>>>()
            })
            .collect::<Option<Vec<_>>>()
            .map(|all| all.concat())
            .unwrap_or_default()
    }

    /// `sigPl` as a [`PostalAddress`]; `None` if it has a member that is not one of its string
    /// fields, so that none is dropped. The raw member has it.
    #[must_use]
    pub fn place(&self) -> Option<PostalAddress> {
        PostalAddress::from_json(self.get("sigPl")?)
    }

    /// `sigD` as a [`SigD`]; `None` if it is absent, `HttpHeaders` or another mechanism, or has a
    /// member that does not read strictly. The raw member has it.
    #[must_use]
    pub fn sig_d(&self) -> Option<SigD> {
        SigD::from_json(self.get("sigD")?)
    }

    /// `kid`.
    #[must_use]
    pub fn kid(&self) -> Option<&str> {
        self.get_str("kid")
    }

    /// `cty`, the media type of the payload.
    #[must_use]
    pub fn content_type(&self) -> Option<&str> {
        self.get_str("cty")
    }

    /// The claimed signing time, from `iat` or, failing it, `sigT`.
    #[must_use]
    pub fn signing_time(&self) -> Option<ClaimedTime> {
        if let Some(seconds) = self.numeric_date("iat") {
            return SigningTime::from_unix_seconds(seconds)
                .ok()
                .map(ClaimedTime::Iat);
        }
        crate::xades::signing_time(self.get_str("sigT")?).map(ClaimedTime::SigT)
    }

    /// `exp`, in seconds after the Unix epoch.
    #[must_use]
    pub fn expires(&self) -> Option<u64> {
        self.numeric_date("exp")
    }

    /// `nbf`, in seconds after the Unix epoch.
    #[must_use]
    pub fn not_before(&self) -> Option<u64> {
        self.numeric_date("nbf")
    }

    /// A `NumericDate` (RFC 7519, section 2) at or after the epoch, its fraction dropped.
    fn numeric_date(&self, name: &str) -> Option<u64> {
        let header = self.headers().find(|h| h.value.get(name).is_some())?;
        let value = header.value.get(name)?;
        if value.kind != Kind::Number {
            return None;
        }
        let text = std::str::from_utf8(header.raw(value)).ok()?;
        if text.contains(['e', 'E']) || text.starts_with('-') {
            return None;
        }
        text.split('.').next()?.parse().ok()
    }
}

fn commitment(entry: &Value) -> Option<CommitmentTypeIndication> {
    if entry.get("qualifiers").is_some() {
        return None;
    }
    let id = entry.get("commId")?.get("id")?.as_str()?;
    let kind = match id.strip_prefix("urn:oid:") {
        Some(oid) => CommitmentType::from_oid(oid.parse().ok()?),
        None => CommitmentType::from_uri(id),
    };
    Some(CommitmentTypeIndication::new(kind))
}

fn time_stamp_token(entry: &Value) -> Option<TimeStampToken> {
    let der = base64_either(entry.get("val")?.as_str()?)?;
    TimeStampToken::read_attribute(&der).ok()
}

/// Strict base64, padded, or strict base64url, unpadded.
pub(super) fn base64_either(text: &str) -> Option<Vec<u8>> {
    Base64::decode_vec(text)
        .or_else(|_| Base64UrlUnpadded::decode_vec(text))
        .ok()
}

fn certificate_digest(value: &Value) -> Option<CertificateDigest> {
    let digest = base64_either(value.get("digVal")?.as_str()?)?;
    Some(CertificateDigest {
        digest_method: value.get("digAlg")?.as_str()?.to_owned(),
        digest,
    })
}
