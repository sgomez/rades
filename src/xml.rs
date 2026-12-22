//! The least of XML that XAdES needs: read a whole file from memory, refusing what conforming
//! readers could see differently (ADR-0004).

mod base;
mod budget;
mod c14n;
mod declaration;
mod encoding;
mod error;
mod extent;
mod insert;
mod navigate;
mod reader;
mod transform;
mod tree;
mod unevaluable;

pub(crate) use budget::Budget;
pub(crate) use c14n::{Canonicalization, Method, NodeSet};
pub use error::XmlError;
pub(crate) use extent::{Extent, Output};
pub(crate) use insert::Splice;
pub(crate) use tree::{Document, Element, NodeId};
pub(crate) use unevaluable::Unevaluable;

/// The namespace of XMLDSig.
pub(crate) const DSIG: &str = "http://www.w3.org/2000/09/xmldsig#";

/// The namespace bound to the `xml` prefix.
const XML: &str = "http://www.w3.org/XML/1998/namespace";
/// The namespace of namespace declarations.
const XMLNS: &str = "http://www.w3.org/2000/xmlns/";

/// Size of a file.
const MAX_SIZE: usize = 64 << 20;
/// Element nesting; the deepest XML in DSS's checkout has 21 levels.
const MAX_DEPTH: usize = 100;
/// Nodes and attributes of a document, which cost far more memory than their bytes.
const MAX_ITEMS: usize = 1 << 20;

#[cfg(test)]
mod tests;
