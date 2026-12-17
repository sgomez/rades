//! The least of XML that XAdES needs: read a whole file from memory, refusing what conforming
//! readers could see differently (ADR-0004).

#[cfg_attr(
    not(test),
    expect(dead_code, reason = "signing and reading canonicalize through it")
)]
mod base;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "signing and reading canonicalize through it")
)]
mod c14n;
mod declaration;
mod encoding;
mod error;
mod navigate;
mod reader;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "protecting earlier signatures evaluates their references"
    )
)]
mod transform;
mod tree;

pub use error::XmlError;
pub(crate) use tree::{Document, NodeId};

/// The namespace of XMLDSig.
const DSIG: &str = "http://www.w3.org/2000/09/xmldsig#";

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
