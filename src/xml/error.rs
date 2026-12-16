//! Why an XML is refused.

use std::fmt;

/// Why rades refused an XML or could not process a reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum XmlError {
    /// Not well-formed or not namespace-well-formed.
    Malformed { offset: usize, reason: &'static str },
    /// A document type declaration.
    Doctype,
    /// An XML version other than 1.0.
    Version(String),
    /// An encoding that is unsupported, contradicts the byte order mark, or has illegal bytes.
    Encoding(String),
    /// A prefix with no namespace in scope.
    UnboundPrefix(String),
    /// A namespace name that is not an absolute URI.
    RelativeNamespace(String),
    /// A declaration that binds `xml`, `xmlns` or their namespaces otherwise.
    ReservedNamespace(String),
    /// A fixed limit was passed.
    Limit(&'static str),
    /// No element has this identifier.
    MissingId(String),
    /// More than one element has this identifier.
    RepeatedId(String),
    /// A transform or canonicalization this engine does not run.
    UnknownTransform(String),
    /// A reference URI that is not `""` or `#id`.
    UnsupportedReference(String),
    /// A base64 transform over something that is not base64.
    Base64,
    /// An insertion that does not fit the node.
    Position(&'static str),
}

impl fmt::Display for XmlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed { offset, reason } => write!(f, "malformed xml at {offset}: {reason}"),
            Self::Doctype => f.write_str("document type declarations are not accepted"),
            Self::Version(v) => write!(f, "xml version {v} is not supported"),
            Self::Encoding(e) => write!(f, "encoding not supported: {e}"),
            Self::UnboundPrefix(p) => write!(f, "prefix {p} is not bound to a namespace"),
            Self::RelativeNamespace(u) => write!(f, "namespace name {u} is not an absolute uri"),
            Self::ReservedNamespace(d) => write!(f, "reserved namespace misused: {d}"),
            Self::Limit(l) => write!(f, "limit passed: {l}"),
            Self::MissingId(id) => write!(f, "no element has the identifier {id}"),
            Self::RepeatedId(id) => write!(f, "more than one element has the identifier {id}"),
            Self::UnknownTransform(t) => write!(f, "transform not supported: {t}"),
            Self::UnsupportedReference(u) => write!(f, "reference uri not supported: {u}"),
            Self::Base64 => f.write_str("invalid base64 content"),
            Self::Position(p) => write!(f, "cannot insert there: {p}"),
        }
    }
}

impl std::error::Error for XmlError {}
