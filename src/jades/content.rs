//! What a signature signs: the JWS Payload, attached or detached, or the data objects `sigD`
//! names (TS 119 182-1, section 5.2.8).

use super::Mechanism;
use super::write::{
    SIG_D_BY_URI, SIG_D_BY_URI_HASH, digest_name, object, short_media_type, strings,
};
use crate::json::insert::string;
use crate::json::to_base64url;
use crate::{DigestAlgorithm, Error};

/// What a new signature signs.
#[derive(Debug, Clone, Copy)]
pub enum Payload<'a> {
    /// The payload, carried in the JWS.
    Attached(&'a [u8]),
    /// The payload, left out of the JWS and without `sigD`.
    Detached(&'a [u8]),
    /// Data objects left out of the JWS and named by `sigD`, all with one mechanism.
    References(&'a [Reference]),
}

/// A data object `sigD` names by its URI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reference {
    uri: String,
    content: Vec<u8>,
    mechanism: Mechanism,
    content_type: Option<String>,
}

impl Reference {
    /// With `ObjectIdByURI`: the signature value covers the content.
    #[must_use]
    pub fn by_uri(uri: impl Into<String>, content: Vec<u8>) -> Self {
        Self::new(uri.into(), content, Mechanism::ObjectIdByUri)
    }

    /// With `ObjectIdByURIHash`: `sigD` carries the hash of the content.
    #[must_use]
    pub fn by_uri_hash(uri: impl Into<String>, content: Vec<u8>) -> Self {
        Self::new(uri.into(), content, Mechanism::ObjectIdByUriHash)
    }

    fn new(uri: String, content: Vec<u8>, mechanism: Mechanism) -> Self {
        Self {
            uri,
            content,
            mechanism,
            content_type: None,
        }
    }

    /// Its media type, written in `ctys` without `application/`; all references or none have
    /// one.
    #[must_use]
    pub fn content_type(mut self, media_type: impl Into<String>) -> Self {
        self.content_type = Some(media_type.into());
        self
    }
}

/// The content of a signature, with its `b64`.
#[derive(Debug, Clone)]
pub(super) struct Content {
    pub(super) b64: bool,
    pub(super) kind: Kind,
}

#[derive(Debug, Clone)]
pub(super) enum Kind {
    Attached(Vec<u8>),
    Detached(Vec<u8>),
    References {
        mechanism: Mechanism,
        uris: Vec<String>,
        objects: Vec<Vec<u8>>,
        content_types: Option<Vec<String>>,
    },
}

impl Content {
    pub(super) fn new(payload: Payload<'_>, b64: bool) -> Result<Self, Error> {
        let kind = match payload {
            Payload::Attached(payload) => Kind::Attached(payload.to_vec()),
            Payload::Detached(payload) => Kind::Detached(payload.to_vec()),
            Payload::References(references) => {
                let [first, ..] = references else {
                    return Err(Error::NoSignedObjects);
                };
                if references.iter().any(|r| r.mechanism != first.mechanism) {
                    return Err(Error::MixedSigDMechanisms);
                }
                let typed = references.iter().filter(|r| r.content_type.is_some());
                let content_types = match typed.count() {
                    0 => None,
                    n if n == references.len() => Some(
                        references
                            .iter()
                            .filter_map(|r| r.content_type.as_deref())
                            .map(|t| short_media_type(t).to_owned())
                            .collect(),
                    ),
                    _ => return Err(Error::PartialContentTypes),
                };
                Kind::References {
                    mechanism: first.mechanism.clone(),
                    uris: references.iter().map(|r| r.uri.clone()).collect(),
                    objects: references.iter().map(|r| r.content.clone()).collect(),
                    content_types,
                }
            }
        };
        Ok(Self { b64, kind })
    }

    pub(super) fn is_attached(&self) -> bool {
        matches!(self.kind, Kind::Attached(_))
    }

    /// One data object as the signing input carries it: base64url unless `b64` is false.
    fn octets(&self, object: &[u8]) -> Vec<u8> {
        if self.b64 {
            to_base64url(object).into_bytes()
        } else {
            object.to_vec()
        }
    }

    fn objects(&self) -> Vec<&[u8]> {
        match &self.kind {
            Kind::Attached(payload) | Kind::Detached(payload) => vec![payload],
            Kind::References { objects, .. } => objects.iter().map(Vec::as_slice).collect(),
        }
    }

    /// What follows the `.` in the signing input; empty for `ObjectIdByURIHash`.
    pub(super) fn signed(&self) -> Vec<u8> {
        if let Kind::References {
            mechanism: Mechanism::ObjectIdByUriHash,
            ..
        } = self.kind
        {
            return Vec::new();
        }
        self.time_stamped()
    }

    /// What a content time stamp covers: each data object as the signing input carries it.
    pub(super) fn time_stamped(&self) -> Vec<u8> {
        self.objects().iter().flat_map(|o| self.octets(o)).collect()
    }

    /// `sigD`, hashing with `digest` for `ObjectIdByURIHash`.
    pub(super) fn signed_data(&self, digest: DigestAlgorithm) -> Result<Option<String>, Error> {
        let Kind::References {
            mechanism,
            uris,
            objects,
            content_types,
        } = &self.kind
        else {
            return Ok(None);
        };
        let mut members = vec![("pars", strings(uris))];
        match mechanism {
            Mechanism::ObjectIdByUri => members.insert(0, ("mId", string(SIG_D_BY_URI))),
            Mechanism::ObjectIdByUriHash => {
                members.insert(0, ("mId", string(SIG_D_BY_URI_HASH)));
                members.push(("hashM", string(digest_name(digest))));
                let hashes = objects
                    .iter()
                    .map(|o| to_base64url(&digest.digest(&self.octets(o))));
                members.push(("hashV", strings(hashes)));
            }
            _ => return Err(Error::UnsupportedSigDMechanism),
        }
        if let Some(types) = content_types {
            members.push(("ctys", strings(types)));
        }
        Ok(Some(object(members)))
    }

    /// The payload as a JSON serialization writes it, a JSON string; none when detached.
    pub(super) fn json_payload(&self) -> Result<Option<String>, Error> {
        let Kind::Attached(payload) = &self.kind else {
            return Ok(None);
        };
        let octets = self.octets(payload);
        let text = String::from_utf8(octets)
            .map_err(|_| Error::UnencodedPayload("a json serialization needs utf-8"))?;
        Ok(Some(string(&text)))
    }

    /// The payload part of a compact JWS, empty when detached.
    pub(super) fn compact_payload(&self) -> Result<Vec<u8>, Error> {
        let Kind::Attached(payload) = &self.kind else {
            return Ok(Vec::new());
        };
        if !self.b64 && payload.contains(&b'.') {
            return Err(Error::UnencodedPayload(
                "a compact payload may not hold a dot",
            ));
        }
        Ok(self.octets(payload))
    }
}
