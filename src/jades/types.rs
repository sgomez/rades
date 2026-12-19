//! What a signature's headers say, as rades reads it.

/// How a JWS is written (RFC 7515 §7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Serialization {
    /// Three base64url parts joined by dots.
    Compact,
    /// A JSON object holding one signature.
    Flattened,
    /// A JSON object with a `signatures` array.
    General,
}

/// The time the signer claims to have signed at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClaimedTime {
    /// `iat`, seconds after the Unix epoch as written; some signers write milliseconds.
    Iat(u64),
    /// `sigT` of TS 119 182-1 V1.1.1, as written.
    SigT(String),
}

/// A digest of a certificate: an entry of `x5t#o` or `sigX5ts`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateDigest {
    pub(super) algorithm: String,
    pub(super) digest: Vec<u8>,
}

impl CertificateDigest {
    /// `digAlg`, as written.
    #[must_use]
    pub fn algorithm(&self) -> &str {
        &self.algorithm
    }

    /// `digVal`, decoded.
    #[must_use]
    pub fn digest(&self) -> &[u8] {
        &self.digest
    }
}

/// How `sigD` names the detached content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mechanism {
    /// `ObjectIdByURI`: the content by URI alone.
    ObjectIdByUri,
    /// `ObjectIdByURIHash`: each URI with the hash of its content.
    ObjectIdByUriHash,
    /// `HttpHeaders`: HTTP header fields.
    HttpHeaders,
    /// Another mechanism, by its URI.
    Other(String),
}

/// `sigD`: the detached content a signature covers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedData {
    pub(super) mechanism: Mechanism,
    pub(super) uris: Vec<String>,
    pub(super) hash_algorithm: Option<String>,
    pub(super) hashes: Vec<Vec<u8>>,
    pub(super) content_types: Vec<String>,
}

impl SignedData {
    /// `mId`.
    #[must_use]
    pub fn mechanism(&self) -> &Mechanism {
        &self.mechanism
    }

    /// `pars`, as written.
    #[must_use]
    pub fn uris(&self) -> &[String] {
        &self.uris
    }

    /// `hashM`, as written.
    #[must_use]
    pub fn hash_algorithm(&self) -> Option<&str> {
        self.hash_algorithm.as_deref()
    }

    /// `hashV`, decoded, one per URI.
    #[must_use]
    pub fn hashes(&self) -> &[Vec<u8>] {
        &self.hashes
    }

    /// `ctys`, as written.
    #[must_use]
    pub fn content_types(&self) -> &[String] {
        &self.content_types
    }
}

/// `sigPId`: the signature policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyId {
    pub(super) id: String,
    pub(super) description: Option<String>,
    pub(super) digest_algorithm: Option<String>,
    pub(super) digest: Option<Vec<u8>>,
    pub(super) digest_spec: Option<bool>,
    pub(super) qualifiers: Vec<Vec<u8>>,
}

impl PolicyId {
    /// `id`, or `id.id` when it is an object: a URI, or an OID as `urn:oid:`.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    /// `desc`, or `id.desc` when `id` is an object.
    #[must_use]
    pub fn description(&self) -> Option<&str> {
        self.description.as_deref()
    }

    /// `digAlg`, as written.
    #[must_use]
    pub fn digest_algorithm(&self) -> Option<&str> {
        self.digest_algorithm.as_deref()
    }

    /// `digVal`, decoded.
    #[must_use]
    pub fn digest(&self) -> Option<&[u8]> {
        self.digest.as_deref()
    }

    /// `digPSp`: whether the digest follows the policy's own specification.
    #[must_use]
    pub fn digest_spec(&self) -> Option<bool> {
        self.digest_spec
    }

    /// `sigPQuals`, each qualifier as its JSON.
    #[must_use]
    pub fn qualifiers(&self) -> &[Vec<u8>] {
        &self.qualifiers
    }
}

/// An entry of `srCms`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Commitment {
    pub(super) id: String,
    pub(super) json: Vec<u8>,
}

impl Commitment {
    /// `commId.id`.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    /// The whole entry as its JSON, qualifiers and all.
    #[must_use]
    pub fn json(&self) -> &[u8] {
        &self.json
    }
}

/// `sigPl`: where the signer claims to be.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Place {
    pub(super) country: Option<String>,
    pub(super) locality: Option<String>,
    pub(super) region: Option<String>,
    pub(super) post_office_box: Option<String>,
    pub(super) postal_code: Option<String>,
    pub(super) street_address: Option<String>,
}

impl Place {
    /// `addressCountry`.
    #[must_use]
    pub fn country(&self) -> Option<&str> {
        self.country.as_deref()
    }

    /// `addressLocality`.
    #[must_use]
    pub fn locality(&self) -> Option<&str> {
        self.locality.as_deref()
    }

    /// `addressRegion`.
    #[must_use]
    pub fn region(&self) -> Option<&str> {
        self.region.as_deref()
    }

    /// `postOfficeBoxNumber`.
    #[must_use]
    pub fn post_office_box(&self) -> Option<&str> {
        self.post_office_box.as_deref()
    }

    /// `postalCode`.
    #[must_use]
    pub fn postal_code(&self) -> Option<&str> {
        self.postal_code.as_deref()
    }

    /// `streetAddress`.
    #[must_use]
    pub fn street_address(&self) -> Option<&str> {
        self.street_address.as_deref()
    }
}

/// `srAts`: the signer's attributes, each as its JSON.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Attributes {
    pub(super) claimed: Vec<Vec<u8>>,
    pub(super) certified: Vec<Vec<u8>>,
    pub(super) signed_assertions: Vec<Vec<u8>>,
}

impl Attributes {
    /// `claimed`.
    #[must_use]
    pub fn claimed(&self) -> &[Vec<u8>] {
        &self.claimed
    }

    /// `certified`.
    #[must_use]
    pub fn certified(&self) -> &[Vec<u8>] {
        &self.certified
    }

    /// `signedAssertions`.
    #[must_use]
    pub fn signed_assertions(&self) -> &[Vec<u8>] {
        &self.signed_assertions
    }
}

/// A time stamp container: `adoTst` or `sigTst`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimeStamp {
    pub(super) tokens: Vec<Vec<u8>>,
    pub(super) canonicalization: Option<String>,
}

impl TimeStamp {
    /// The DER of each token in `tstTokens`.
    #[must_use]
    pub fn tokens(&self) -> &[Vec<u8>] {
        &self.tokens
    }

    /// `canonAlg`, as written.
    #[must_use]
    pub fn canonicalization(&self) -> Option<&str> {
        self.canonicalization.as_deref()
    }
}

/// `sigPSt`: the signature policy document, stored in `etsiU`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyStore {
    pub(super) document: Option<Vec<u8>>,
    pub(super) json: Vec<u8>,
}

impl PolicyStore {
    /// `sigPolDoc`, decoded.
    #[must_use]
    pub fn document(&self) -> Option<&[u8]> {
        self.document.as_deref()
    }

    /// The whole component value as its JSON, `spDSpec` included.
    #[must_use]
    pub fn json(&self) -> &[u8] {
        &self.json
    }
}

/// How an `etsiU` component is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Encoding {
    /// A base64url string of its JSON.
    Base64Url,
    /// Its JSON as it is.
    Clear,
}

/// An element of `etsiU`, kept as found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Component {
    pub(super) name: Option<String>,
    pub(super) encoding: Encoding,
    pub(super) raw: Vec<u8>,
    pub(super) json: Vec<u8>,
}

impl Component {
    /// The name of its one member, such as `sigTst`; none when it is not an object of one member.
    #[must_use]
    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    /// How it is written.
    #[must_use]
    pub fn encoding(&self) -> Encoding {
        self.encoding
    }

    /// Its bytes in the JWS: the base64url text without quotes, or the clear JSON.
    #[must_use]
    pub fn raw(&self) -> &[u8] {
        &self.raw
    }

    /// Its JSON, decoded from base64url when it is so written.
    #[must_use]
    pub fn json(&self) -> &[u8] {
        &self.json
    }
}
