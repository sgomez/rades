//! `XAdES` signatures (EN 319 132-1) in XML documents (ADR-0004).

mod options;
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

use self::signature::{DECLARATION, Draft, Signer, derive_id};
use crate::xml::{DSIG, Splice};
use crate::{Certificate, Error, SignatureAlgorithm, SigningTime, xml};

/// What an enveloped signature leaves out of the document it signs; there is no default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EnvelopedForm {
    /// `enveloped-signature`: only this signature, so it also protects every signature already in
    /// the content, and a later co-signature would break it.
    Alone,
    /// An XPath Filter 2.0 that leaves out every `ds:Signature`, open to later co-signatures.
    Open,
}

/// Phase 1 of a B-B signature that envelops `content`, any bytes, in a base64 `ds:Object`.
///
/// `mime_type` becomes the `DataObjectFormat` of the content.
///
/// # Errors
/// - [`Error::AlgorithmMismatch`] if `algorithm` does not fit the certificate's key.
/// - [`Error::NoXmlSignatureMethod`] for RSA PKCS#1 v1.5 with SHA-3.
/// - [`Error::EmptyText`] if `mime_type` is blank.
/// - [`Error::CanonicalizationWithComments`] if the options choose one.
pub fn sign_enveloping(
    content: &[u8],
    mime_type: &str,
    certificate: &Certificate,
    algorithm: SignatureAlgorithm,
    signing_time: SigningTime,
    options: &Options,
) -> Result<PendingSignature, Error> {
    check_mime_type(mime_type)?;
    let id = derive_id(&[
        b"enveloping",
        content,
        mime_type.as_bytes(),
        &certificate.inner().to_der()?,
        algorithm.to_string().as_bytes(),
        signing_time.to_xml().as_bytes(),
        options.written_canonicalization()?.uri().as_bytes(),
    ]);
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
            digest: Some(algorithm.digest_algorithm().digest(content)),
            mime_type: mime_type.to_owned(),
        }],
        signer: Signer {
            certificate,
            algorithm,
            time: signing_time,
            options,
        },
        id,
        splice: Splice::new_document(DECLARATION),
    }
    .pending()
}

fn check_mime_type(mime_type: &str) -> Result<(), Error> {
    if mime_type.trim().is_empty() {
        return Err(Error::EmptyText { field: "mime type" });
    }
    Ok(())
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

    /// Phase 1 of a B-B signature of the whole document, inserted as the last child of its root.
    ///
    /// `mime_type` becomes the `DataObjectFormat` of the document. Nothing else in the document
    /// changes, except that an empty-element root gets an end tag; what rades inserts is in the
    /// document's encoding, with characters it cannot hold as character references.
    ///
    /// # Errors
    /// - [`Error::AlreadySigned`] if the document holds a `ds:Signature`.
    /// - [`Error::InheritedXmlAttribute`] if the root carries `xml:base`, `xml:lang` or
    ///   `xml:space` and the options' signature canonicalization is not exclusive.
    /// - The errors of [`sign_enveloping`].
    pub fn sign_enveloped(
        &self,
        form: EnvelopedForm,
        mime_type: &str,
        certificate: &Certificate,
        algorithm: SignatureAlgorithm,
        signing_time: SigningTime,
        options: &Options,
    ) -> Result<PendingSignature, Error> {
        check_mime_type(mime_type)?;
        if self
            .xml
            .elements()
            .any(|e| self.xml.is(e, DSIG, "Signature"))
        {
            return Err(Error::AlreadySigned);
        }
        let content = options.content_c14n()?;
        let leave_out = match form {
            EnvelopedForm::Alone => signature::Transform::Enveloped,
            EnvelopedForm::Open => signature::Transform::SubtractSignatures,
        };
        let id = derive_id(&[
            b"enveloped",
            match form {
                EnvelopedForm::Alone => b"alone",
                EnvelopedForm::Open => b"open",
            },
            self.xml.bytes(),
            mime_type.as_bytes(),
            &certificate.inner().to_der()?,
            algorithm.to_string().as_bytes(),
            signing_time.to_xml().as_bytes(),
            options.written_canonicalization()?.uri().as_bytes(),
            content.uri().as_bytes(),
        ]);
        Draft {
            objects: String::new(),
            references: vec![signature::Reference {
                uri: String::new(),
                kind: None,
                transforms: vec![leave_out, signature::Transform::Canonicalize(content)],
                digest: None,
                mime_type: mime_type.to_owned(),
            }],
            signer: Signer {
                certificate,
                algorithm,
                time: signing_time,
                options,
            },
            id,
            splice: self.xml.last_child_of_root(),
        }
        .pending()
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
