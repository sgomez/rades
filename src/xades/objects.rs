//! The signed objects of a signature that starts without an XML: enveloped in it or detached.

use std::fmt::Write as _;

use base64ct::{Base64, Encoding};
use der::Encode;

use super::signature::{self, DECLARATION, Draft, PendingSignature, Signer, derive_id};
use super::{Options, Root, uri};
use crate::xml::Splice;
use crate::{Certificate, Error, SignatureAlgorithm, SigningTime};

/// Bytes to envelop in a base64 `ds:Object`, with the MIME type of its `DataObjectFormat`.
#[derive(Debug, Clone, Copy)]
pub struct Object<'a> {
    mime_type: &'a str,
    content: &'a [u8],
}

impl<'a> Object<'a> {
    /// Any bytes, with their MIME type.
    #[must_use]
    pub fn new(mime_type: &'a str, content: &'a [u8]) -> Self {
        Self { mime_type, content }
    }
}

#[derive(Debug, Clone, Copy)]
enum Source<'a> {
    Bytes(&'a [u8]),
    Digest(&'a [u8]),
}

/// A signed object kept outside the signature, named by its URI, with its MIME type.
#[derive(Debug, Clone, Copy)]
pub struct Detached<'a> {
    uri: &'a str,
    mime_type: &'a str,
    source: Source<'a>,
}

impl<'a> Detached<'a> {
    /// An object whose bytes are at hand; the reference digests them as they are.
    #[must_use]
    pub fn from_bytes(uri: &'a str, mime_type: &'a str, content: &'a [u8]) -> Self {
        Self {
            uri,
            mime_type,
            source: Source::Bytes(content),
        }
    }

    /// An object kept elsewhere, such as a foreign XML, given by the digest of its bytes in the
    /// digest algorithm of the signature algorithm.
    #[must_use]
    pub fn from_digest(uri: &'a str, mime_type: &'a str, digest: &'a [u8]) -> Self {
        Self {
            uri,
            mime_type,
            source: Source::Digest(digest),
        }
    }
}

pub(super) fn check_mime_type(mime_type: &str) -> Result<(), Error> {
    if mime_type.trim().is_empty() {
        return Err(Error::EmptyText { field: "mime type" });
    }
    Ok(())
}

/// Phase 1 of a B-B signature that envelops `content`, any bytes, in a base64 `ds:Object`.
///
/// `mime_type` becomes the `DataObjectFormat` of the content.
///
/// # Errors
/// As [`sign_enveloping_all`].
pub fn sign_enveloping(
    content: &[u8],
    mime_type: &str,
    certificate: &Certificate,
    algorithm: SignatureAlgorithm,
    signing_time: SigningTime,
    options: &Options,
) -> Result<PendingSignature, Error> {
    sign_enveloping_all(
        &[Object::new(mime_type, content)],
        certificate,
        algorithm,
        signing_time,
        options,
    )
}

/// Phase 1 of a B-B signature that envelops each of `objects` in its own base64 `ds:Object`.
///
/// Each object has its reference and its `DataObjectFormat`.
///
/// # Errors
/// - [`Error::NoSignedObjects`] if `objects` is empty.
/// - [`Error::AlgorithmMismatch`] if `algorithm` does not fit the certificate's key.
/// - [`Error::AlgorithmNotInFormat`] for Ed25519.
/// - [`Error::LegacyDigestAlgorithm`] for SHA-1 without [`Options::legacy_digests`].
/// - [`Error::NoXmlSignatureMethod`] for RSA PKCS#1 v1.5 with SHA-3.
/// - [`Error::EmptyText`] if a MIME type is blank.
/// - [`Error::CanonicalizationWithComments`] if the options choose one.
/// - [`Error::PolicyHashLength`] if the hash of the policy does not fit its algorithm.
pub fn sign_enveloping_all(
    objects: &[Object],
    certificate: &Certificate,
    algorithm: SignatureAlgorithm,
    signing_time: SigningTime,
    options: &Options,
) -> Result<PendingSignature, Error> {
    let Some(first) = objects.first() else {
        return Err(Error::NoSignedObjects);
    };
    objects
        .iter()
        .try_for_each(|o| check_mime_type(o.mime_type))?;
    options.no_insertion_point()?;
    let policy = options.policy_property()?;
    let der = certificate.inner().to_der()?;
    let time = signing_time.to_xml();
    let written = options.written_canonicalization()?.uri();
    let algorithm_name = algorithm.to_string();
    let mut parts: Vec<&[u8]> = vec![
        b"enveloping",
        first.content,
        first.mime_type.as_bytes(),
        &der,
        algorithm_name.as_bytes(),
        time.as_bytes(),
        written.as_bytes(),
    ];
    for object in &objects[1..] {
        parts.extend([object.content, object.mime_type.as_bytes()]);
    }
    if !policy.is_empty() {
        parts.push(policy.as_bytes());
    }
    let id = derive_id(&parts);
    let mut markup = String::new();
    let mut references = Vec::new();
    for (i, object) in objects.iter().enumerate() {
        let name = if i == 0 {
            format!("o-{id}")
        } else {
            format!("o-{id}-{}", i + 1)
        };
        let _ = write!(
            markup,
            "<ds:Object Id=\"{name}\">{}</ds:Object>",
            Base64::encode_string(object.content)
        );
        references.push(signature::Reference {
            uri: format!("#{name}"),
            kind: Some(uri::OBJECT),
            transforms: vec![signature::Transform::Base64],
            digest: Some(algorithm.digest_in("XAdES")?.digest(object.content)),
            mime_type: Some(object.mime_type.to_owned()),
            output: Some(object.content.to_vec()),
        });
    }
    Draft {
        objects: markup,
        references,
        signer: Signer {
            certificate: certificate.clone(),
            algorithm,
            time: signing_time,
            options: options.clone(),
        },
        content_time_stamp: None,
        individual_time_stamps: Vec::new(),
        id,
        splice: Splice::new_document(DECLARATION),
    }
    .pending()
}

pub(super) fn external_references(
    references: &[Detached],
    algorithm: SignatureAlgorithm,
) -> Result<Vec<signature::Reference>, Error> {
    if references.is_empty() {
        return Err(Error::NoSignedObjects);
    }
    let digest_algorithm = algorithm.digest_in("XAdES")?;
    references
        .iter()
        .map(|reference| {
            check_mime_type(reference.mime_type)?;
            if reference.uri.is_empty() || reference.uri.starts_with('#') {
                return Err(Error::NotAnExternalUri);
            }
            let digest = match reference.source {
                Source::Bytes(content) => digest_algorithm.digest(content),
                Source::Digest(digest) => {
                    digest_algorithm.check_length(digest)?;
                    digest.to_vec()
                }
            };
            Ok(signature::Reference {
                uri: reference.uri.to_owned(),
                kind: None,
                transforms: Vec::new(),
                digest: Some(digest),
                mime_type: Some(reference.mime_type.to_owned()),
                output: match reference.source {
                    Source::Bytes(content) => Some(content.to_vec()),
                    Source::Digest(_) => None,
                },
            })
        })
        .collect()
}

/// Phase 1 of a B-B signature over objects that stay outside it, each by its URI.
///
/// The references carry no transform: each digests its object's bytes as they are.
///
/// # Errors
/// - [`Error::NoSignedObjects`] if `references` is empty.
/// - [`Error::NotAnExternalUri`] if a URI is empty or starts with `#`.
/// - [`Error::DigestLength`] if a digest is not as long as the signature algorithm's digest.
/// - [`Error::AlgorithmMismatch`] if `algorithm` does not fit the certificate's key.
/// - [`Error::AlgorithmNotInFormat`] for Ed25519.
/// - [`Error::LegacyDigestAlgorithm`] for SHA-1 without [`Options::legacy_digests`].
/// - [`Error::NoXmlSignatureMethod`] for RSA PKCS#1 v1.5 with SHA-3.
/// - [`Error::EmptyText`] if a MIME type is blank.
/// - [`Error::CanonicalizationWithComments`] if the options choose one.
/// - [`Error::PolicyHashLength`] if the hash of the policy does not fit its algorithm.
pub fn sign_detached(
    references: &[Detached],
    certificate: &Certificate,
    algorithm: SignatureAlgorithm,
    signing_time: SigningTime,
    options: &Options,
) -> Result<PendingSignature, Error> {
    detached_in(
        Splice::new_document(DECLARATION),
        b"",
        references,
        Signer {
            certificate: certificate.clone(),
            algorithm,
            time: signing_time,
            options: options.clone(),
        },
    )
}

/// Phase 1 of [`sign_detached`] with the signature as the only child of a new `root`.
pub(crate) fn sign_detached_in_root(
    root: Root,
    references: &[Detached],
    certificate: &Certificate,
    algorithm: SignatureAlgorithm,
    signing_time: SigningTime,
    options: &Options,
) -> Result<PendingSignature, Error> {
    let (start, end) = root.tags()?;
    let bindings: Vec<(&str, &str)> = root.binding().into_iter().collect();
    let splice = Splice::new_document(DECLARATION).wrapped(start.clone(), end, &bindings);
    detached_in(
        splice,
        start.as_bytes(),
        references,
        Signer {
            certificate: certificate.clone(),
            algorithm,
            time: signing_time,
            options: options.clone(),
        },
    )
}

/// `root` is the start tag of what wraps the signature, empty for none.
fn detached_in(
    splice: Splice,
    root: &[u8],
    references: &[Detached],
    signer: Signer,
) -> Result<PendingSignature, Error> {
    let (algorithm, options) = (signer.algorithm, &signer.options);
    let detached = external_references(references, algorithm)?;
    options.no_insertion_point()?;
    let policy = options.policy_property()?;
    let der = signer.certificate.inner().to_der()?;
    let time = signer.time.to_xml();
    let written = options.written_canonicalization()?.uri();
    let algorithm_name = algorithm.to_string();
    let mut parts: Vec<&[u8]> = vec![
        b"detached",
        &der,
        algorithm_name.as_bytes(),
        time.as_bytes(),
        written.as_bytes(),
    ];
    for reference in &detached {
        parts.extend([
            reference.uri.as_bytes(),
            reference
                .mime_type
                .as_deref()
                .unwrap_or_default()
                .as_bytes(),
            reference.digest.as_deref().unwrap_or_default(),
        ]);
    }
    if !policy.is_empty() {
        parts.push(policy.as_bytes());
    }
    if !root.is_empty() {
        parts.push(root);
    }
    let id = derive_id(&parts);
    Draft {
        objects: String::new(),
        references: detached,
        signer,
        content_time_stamp: None,
        individual_time_stamps: Vec::new(),
        id,
        splice,
    }
    .pending()
}

/// Phase 1 of a B-B signature over a `ds:Manifest` that lists `members`, each by its URI.
///
/// The signature has one reference, to the manifest, and the manifest one for each member, so a
/// manifest cannot hold another. Only the manifest's reference has a `DataObjectFormat`, `text/xml`
/// (EN 319 132-1 ties it to the references of the signature); a member's MIME type is checked
/// and then not written.
///
/// # Errors
/// As [`sign_detached`].
pub fn sign_manifest(
    members: &[Detached],
    certificate: &Certificate,
    algorithm: SignatureAlgorithm,
    signing_time: SigningTime,
    options: &Options,
) -> Result<PendingSignature, Error> {
    let listed = external_references(members, algorithm)?;
    options.no_insertion_point()?;
    let policy = options.policy_property()?;
    let der = certificate.inner().to_der()?;
    let time = signing_time.to_xml();
    let written = options.written_canonicalization()?;
    let algorithm_name = algorithm.to_string();
    let mut parts: Vec<&[u8]> = vec![
        b"manifest",
        &der,
        algorithm_name.as_bytes(),
        time.as_bytes(),
        written.uri().as_bytes(),
    ];
    for member in &listed {
        parts.extend([
            member.uri.as_bytes(),
            member.mime_type.as_deref().unwrap_or_default().as_bytes(),
            member.digest.as_deref().unwrap_or_default(),
        ]);
    }
    if !policy.is_empty() {
        parts.push(policy.as_bytes());
    }
    let id = derive_id(&parts);
    let mut markup = format!("<ds:Object><ds:Manifest Id=\"m-{id}\">");
    for (i, member) in listed.iter().enumerate() {
        let name = format!("m-{id}-{}", i + 1);
        let _ = write!(
            markup,
            "<ds:Reference Id=\"{name}\" URI=\"{}\">{}</ds:Reference>",
            signature::escape(&member.uri, true),
            signature::digest_element(
                algorithm.digest_in("XAdES")?,
                member.digest.as_deref().unwrap_or_default()
            )
        );
    }
    markup.push_str("</ds:Manifest></ds:Object>");
    Draft {
        objects: markup,
        references: vec![signature::Reference {
            uri: format!("#m-{id}"),
            kind: Some(uri::MANIFEST),
            transforms: vec![signature::Transform::Canonicalize(written)],
            digest: None,
            mime_type: Some("text/xml".to_owned()),
            output: None,
        }],
        signer: Signer {
            certificate: certificate.clone(),
            algorithm,
            time: signing_time,
            options: options.clone(),
        },
        content_time_stamp: None,
        individual_time_stamps: Vec::new(),
        id,
        splice: Splice::new_document(DECLARATION),
    }
    .pending()
}
