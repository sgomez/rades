//! `XAdES` signatures (EN 319 132-1) in XML documents (ADR-0004).

pub use crate::xml::XmlError;

use crate::{Error, xml};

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
