//! `XAdES` signatures (EN 319 132-1) in XML documents (ADR-0004).

mod options;
mod signature;
mod uri;

pub use crate::xml::XmlError;
pub use options::{Canonicalization, Options};
pub use signature::PendingSignature;

use der::Encode;

use self::signature::{Draft, Reference, Signer, Transform, derive_id};
use crate::{Certificate, Error, SignatureAlgorithm, SigningTime, base64, xml};

/// Phase 1 of a B-B signature that envelops `content`, any bytes, in a base64 `ds:Object`.
///
/// `mime_type` becomes the `DataObjectFormat` of the content.
///
/// # Errors
/// - [`Error::AlgorithmMismatch`] if `algorithm` does not fit the certificate's key.
/// - [`Error::NoXmlSignatureMethod`] for RSA PKCS#1 v1.5 with SHA-3.
/// - [`Error::EmptyText`] if `mime_type` is blank.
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
    let id = derive_id(&[
        b"enveloping",
        content,
        mime_type.as_bytes(),
        &certificate.inner().to_der()?,
        algorithm.to_string().as_bytes(),
        signing_time.to_xml().as_bytes(),
        options.signature_canonicalization.engine().uri().as_bytes(),
    ]);
    let object = format!("o-{id}");
    Draft {
        objects: format!(
            "<ds:Object Id=\"{object}\">{}</ds:Object>",
            base64::encode(content)
        ),
        references: vec![Reference {
            uri: format!("#{object}"),
            kind: Some(uri::OBJECT),
            transforms: vec![Transform::Base64],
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
        Ok(Self {
            xml: xml::Document::parse(bytes)?,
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
}
