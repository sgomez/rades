//! `sigD`: several detached documents under one signature (TS 119 182-1, section 5.2.8).

use base64ct::{Base64, Base64UrlUnpadded, Encoding as _};

use crate::json::{Value, array, base64url, object, string};
use crate::{DigestAlgorithm, Error, SignatureAlgorithm};

const BY_URI: &str = "http://uri.etsi.org/19182/ObjectIdByURI";
const BY_URI_HASH: &str = "http://uri.etsi.org/19182/ObjectIdByURIHash";

/// How `sigD` ties the signature to its documents.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Mechanism {
    /// The documents, one after another, are the payload that is signed.
    ObjectIdByUri,
    /// The payload is empty and `hashV` holds the hash of each document.
    ObjectIdByUriHash,
}

impl Mechanism {
    fn uri(self) -> &'static str {
        match self {
            Self::ObjectIdByUri => BY_URI,
            Self::ObjectIdByUriHash => BY_URI_HASH,
        }
    }
}

/// A document a `sigD` names: its URI, and its bytes, which rades never fetches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reference<'a> {
    uri: &'a str,
    content: &'a [u8],
}

impl<'a> Reference<'a> {
    /// The document named `uri`, with its `content`.
    #[must_use]
    pub fn new(uri: &'a str, content: &'a [u8]) -> Self {
        Self { uri, content }
    }

    pub(super) fn uri(&self) -> &'a str {
        self.uri
    }

    pub(super) fn content(&self) -> &'a [u8] {
        self.content
    }
}

/// The octets one document adds to the payload: its bytes, base64url-encoded unless `b64` is false.
pub(super) fn octets(content: &[u8], unencoded: bool) -> Vec<u8> {
    if unencoded {
        content.to_vec()
    } else {
        base64url(content).into_bytes()
    }
}

/// What a `sigD` adds to a signature: its member, and the payload that contributes to the value.
pub(super) struct Written {
    pub(super) member: String,
    pub(super) payload: Vec<u8>,
}

/// The digest `hashV` uses for `algorithm`, with its `hashM`: that of the signature, SHA-512 for
/// Ed25519.
pub(super) fn hash_for(
    algorithm: SignatureAlgorithm,
) -> Result<(DigestAlgorithm, &'static str), Error> {
    match algorithm
        .digest_algorithm()
        .unwrap_or(DigestAlgorithm::Sha512)
    {
        DigestAlgorithm::Sha256 => Ok((DigestAlgorithm::Sha256, "S256")),
        DigestAlgorithm::Sha384 => Ok((DigestAlgorithm::Sha384, "S384")),
        DigestAlgorithm::Sha512 => Ok((DigestAlgorithm::Sha512, "S512")),
        _ => Err(Error::NoJwsAlgorithm { algorithm }),
    }
}

pub(super) fn write(
    mechanism: Mechanism,
    references: &[Reference<'_>],
    (digest, name): (DigestAlgorithm, &str),
    unencoded: bool,
) -> Result<Written, Error> {
    if references.is_empty() {
        return Err(Error::SigDWithoutReferences);
    }
    let pars = array(references.iter().map(|reference| string(reference.uri)));
    let mut members = vec![("mId", string(mechanism.uri())), ("pars", pars)];
    let payload = match mechanism {
        Mechanism::ObjectIdByUri => references
            .iter()
            .flat_map(|reference| octets(reference.content, unencoded))
            .collect(),
        Mechanism::ObjectIdByUriHash => {
            members.push(("hashM", string(name)));
            let hashes = references.iter().map(|reference| {
                string(&base64url(
                    &digest.digest(&octets(reference.content, unencoded)),
                ))
            });
            members.push(("hashV", array(hashes)));
            Vec::new()
        }
    };
    Ok(Written {
        member: object(members),
        payload,
    })
}

/// The `sigD` of a signature, when it is one of the two mechanisms rades understands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigD {
    mechanism: Mechanism,
    uris: Vec<String>,
    hash_method: Option<String>,
    hash_values: Vec<Vec<u8>>,
    content_types: Vec<String>,
}

impl SigD {
    /// The mechanism of `mId`.
    #[must_use]
    pub fn mechanism(&self) -> Mechanism {
        self.mechanism
    }

    /// The `pars`: the URI of each document, in order.
    #[must_use]
    pub fn uris(&self) -> &[String] {
        &self.uris
    }

    /// `hashM`, as written, for `ObjectIdByURIHash`.
    #[must_use]
    pub fn hash_method(&self) -> Option<&str> {
        self.hash_method.as_deref()
    }

    /// The `hashV`, each read in base64 or base64url; empty for `ObjectIdByURI`.
    #[must_use]
    pub fn hash_values(&self) -> &[Vec<u8>] {
        &self.hash_values
    }

    /// The `ctys`, as written; empty if absent.
    #[must_use]
    pub fn content_types(&self) -> &[String] {
        &self.content_types
    }

    pub(super) fn from_json(value: &Value) -> Option<Self> {
        let mechanism = match value.get("mId")?.as_str()? {
            BY_URI => Mechanism::ObjectIdByUri,
            BY_URI_HASH => Mechanism::ObjectIdByUriHash,
            _ => return None,
        };
        let uris = strings(value.get("pars")?)?;
        let content_types = value.get("ctys").map_or(Some(Vec::new()), strings)?;
        let (hash_method, hash_values) = match mechanism {
            Mechanism::ObjectIdByUri => (None, Vec::new()),
            Mechanism::ObjectIdByUriHash => {
                let hash_values = strings(value.get("hashV")?)?
                    .iter()
                    .map(|text| {
                        Base64::decode_vec(text)
                            .or_else(|_| Base64UrlUnpadded::decode_vec(text))
                            .ok()
                            .filter(|digest| !digest.is_empty())
                    })
                    .collect::<Option<Vec<_>>>()?;
                if hash_values.len() != uris.len() {
                    return None;
                }
                (Some(value.get("hashM")?.as_str()?.to_owned()), hash_values)
            }
        };
        Some(Self {
            mechanism,
            uris,
            hash_method,
            hash_values,
            content_types,
        })
    }
}

fn strings(value: &Value) -> Option<Vec<String>> {
    value
        .as_array()?
        .iter()
        .map(|element| element.as_str().map(str::to_owned))
        .collect()
}
