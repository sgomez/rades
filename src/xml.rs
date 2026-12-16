//! The least of XML that XAdES needs: read a whole file, canonicalize it, insert into it (ADR-0004).
//!
//! A node that is not in the document yet (`ds:SignedInfo`, `xades:SignedProperties`) is
//! canonicalized at its final place: insert its text, parse the result and canonicalize the node
//! there, which [`Document::canonicalize_inserted`] does in one call. The inherited namespaces,
//! `xml:` attributes and `xml:base` are then the ones a verifier sees, whatever the method.
#![allow(dead_code, unused_imports)]

mod base;
mod c14n;
mod encoding;
mod error;
mod insert;
mod reader;
mod transform;
mod tree;

pub(crate) use c14n::{Canonicalization, Method, NodeSet};
pub(crate) use encoding::Encoding;
pub(crate) use error::XmlError;
pub(crate) use insert::Position;
pub(crate) use transform::{Data, Transform, apply, reference_octets};
pub(crate) use tree::{Attribute, Document, Element, Kind, Node, NodeId};

/// The `XMLDSig` namespace.
pub(crate) const DSIG: &str = "http://www.w3.org/2000/09/xmldsig#";
/// The namespace bound to the `xml` prefix.
pub(crate) const XML: &str = "http://www.w3.org/XML/1998/namespace";
/// The namespace of namespace declarations.
pub(crate) const XMLNS: &str = "http://www.w3.org/2000/xmlns/";

/// Element nesting, as in libxml2.
pub(crate) const MAX_DEPTH: usize = 256;
/// Attributes and namespace declarations in one start tag, as in the JDK.
pub(crate) const MAX_ATTRIBUTES: usize = 200;
/// Size of a file, as in the PDF reader.
pub(crate) const MAX_SIZE: usize = 64 << 20;

#[cfg(test)]
mod tests;
