//! `XAdES` signatures (EN 319 132-1) in XML documents (ADR-0004).

mod content_time_stamp;
mod objects;
mod options;
mod read;
mod signature;
mod uri;

pub use crate::xml::XmlError;
pub use objects::{Detached, Object, sign_detached, sign_enveloping, sign_enveloping_all};
pub use options::Options;
pub use read::{
    Canonicalization, CertificateReference, Generation, IssuerSerial, Property, Reference,
    Signature, SigningCertificate, Transform, UncoveredElement, XPathFilter,
};
pub use signature::PendingSignature;

use crate::{Error, xml};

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
