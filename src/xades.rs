//! `XAdES` signatures (EN 319 132-1) in XML documents (ADR-0004).

mod options;
mod policy;
mod read;
mod signature;
mod uri;

pub use crate::xml::XmlError;
pub use options::Options;
pub use read::{
    Canonicalization, CertificateReference, Generation, IssuerSerial, Property, Reference,
    Signature, SigningCertificate, Transform, UncoveredElement, XPathFilter,
};
pub use signature::PendingSignature;

use base64ct::{Base64, Encoding};
use der::Encode;

use self::signature::{Draft, Signer, derive_id};
use crate::{Certificate, Error, SignatureAlgorithm, SigningTime, xml};

/// Phase 1 of a B-B signature that envelops `content`, any bytes, in a base64 `ds:Object`.
///
/// `mime_type` becomes the `DataObjectFormat` of the content.
///
/// # Errors
/// - [`Error::AlgorithmMismatch`] if `algorithm` does not fit the certificate's key.
/// - [`Error::NoXmlSignatureMethod`] for RSA PKCS#1 v1.5 with SHA-3.
/// - [`Error::EmptyText`] if `mime_type` is blank.
/// - [`Error::CanonicalizationWithComments`] if the options choose one.
/// - [`Error::PolicyHashLength`] if the hash of the policy does not fit its algorithm.
pub fn sign_enveloping(
    content: &[u8],
    mime_type: &str,
    certificate: &Certificate,
    algorithm: SignatureAlgorithm,
    signing_time: SigningTime,
    options: &Options,
) -> Result<PendingSignature, Error> {
    if mime_type.trim().is_empty() {
        return Err(Error::EmptyText { field: "mime type" });
    }
    let policy = options.policy_property()?;
    let certificate_der = certificate.inner().to_der()?;
    let algorithm_name = algorithm.to_string();
    let time = signing_time.to_xml();
    let c14n = options.written_canonicalization()?;
    let mut parts: Vec<&[u8]> = vec![
        b"enveloping",
        content,
        mime_type.as_bytes(),
        &certificate_der,
        algorithm_name.as_bytes(),
        time.as_bytes(),
        c14n.uri().as_bytes(),
    ];
    if !policy.is_empty() {
        parts.push(policy.as_bytes());
    }
    let id = derive_id(&parts);
    let object = format!("o-{id}");
    Draft {
        objects: format!(
            "<ds:Object Id=\"{object}\">{}</ds:Object>",
            Base64::encode_string(content)
        ),
        references: vec![signature::Reference {
            uri: format!("#{object}"),
            kind: Some(uri::OBJECT),
            transforms: vec![signature::Transform::Base64],
            digest: algorithm.digest_algorithm().digest(content),
            mime_type: mime_type.to_owned(),
        }],
        signer: Signer {
            certificate,
            algorithm,
            time: signing_time,
            options,
        },
        id,
    }
    .pending()
}

/// An XML document, read once.
#[derive(Debug, Clone)]
pub struct Document {
    xml: xml::Document,
    signatures: Vec<Signature>,
    uncovered: Vec<UncoveredElement>,
}

impl Document {
    /// Reads a whole XML 1.0 document in UTF-8, UTF-16, US-ASCII or ISO-8859-1.
    ///
    /// A document that conforming readers could read differently is refused, never repaired.
    ///
    /// # Errors
    /// [`Error::Xml`] if the document is not namespace-well-formed, has a document type
    /// declaration, is in another version or encoding, has a relative namespace name or exceeds a
    /// fixed limit.
    pub fn open(bytes: &[u8]) -> Result<Self, Error> {
        let xml = xml::Document::parse(bytes)?;
        Ok(Self {
            signatures: read::signatures(&xml),
            uncovered: read::uncovered(&xml),
            xml,
        })
    }

    /// The identifier values that more than one element has, in the order they first appear.
    ///
    /// An identifier is the value of an attribute whose local name is `id` in any case, such as
    /// `Id` or `xml:id`.
    #[must_use]
    pub fn repeated_ids(&self) -> Vec<&str> {
        self.xml.repeated_ids()
    }

    /// The signatures that countersign no other, in document order, each with its
    /// countersignatures: the roots of the signer tree.
    ///
    /// Reading runs no transform, fetches nothing and verifies nothing.
    #[must_use]
    pub fn signatures(&self) -> &[Signature] {
        &self.signatures
    }

    /// The largest elements that no reference of any signature points at, in document order.
    ///
    /// A reference covers its target before any transform: a reference to the whole document
    /// covers every element, even if a transform then leaves some out.
    #[must_use]
    pub fn uncovered_elements(&self) -> &[UncoveredElement] {
        &self.uncovered
    }
}
