//! Why a reference has no octets to digest.

use std::fmt;

use super::transform::ENVELOPED;

/// Why rades cannot tell what a reference covers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Unevaluable {
    /// A URI outside the document, or none.
    External(String),
    /// A same-document URI of a form rades does not resolve.
    UnsupportedUri(String),
    /// No element has the identifier.
    MissingId(String),
    /// More than one element has the identifier.
    RepeatedId(String),
    /// A transform rades does not run, by its algorithm URI.
    UnknownTransform(String),
    /// An `XPath` that is not a known spelling of "leave out the signatures".
    UnknownXPath {
        /// The transform it is of: `XPath` 1.0 or Filter 2.0.
        algorithm: &'static str,
        expression: String,
    },
    /// `enveloped-signature` on a target inside the signature that holds it.
    EnvelopedInOwnSignature,
    /// `enveloped-signature` on octets, where no signature encloses the data.
    EnvelopedAfterOctets,
    /// Text that the base64 transform cannot decode.
    Base64,
    /// Octets that a later transform cannot read as XML.
    Malformed,
    /// XML that rades refuses to read, by the algorithm URI of the transform that would.
    Refused(String),
    /// More work than the [`Budget`] has left.
    WorkLimit,
}

impl fmt::Display for Unevaluable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::External(uri) => write!(f, "external reference {uri:?}"),
            Self::UnsupportedUri(uri) => write!(f, "unsupported reference uri {uri:?}"),
            Self::MissingId(id) => write!(f, "no element has the identifier {id:?}"),
            Self::RepeatedId(id) => write!(f, "several elements have the identifier {id:?}"),
            Self::UnknownTransform(uri) => write!(f, "unknown transform {uri}"),
            Self::UnknownXPath { expression, .. } => write!(f, "unknown xpath {expression:?}"),
            Self::EnvelopedInOwnSignature => {
                f.write_str("enveloped-signature inside its own signature")
            }
            Self::EnvelopedAfterOctets => f.write_str("enveloped-signature after octets"),
            Self::Base64 => f.write_str("base64 transform over text that is not base64"),
            Self::Malformed => f.write_str("transform output is not xml"),
            Self::WorkLimit => f.write_str("too much work for one document"),
            Self::Refused(_) => f.write_str("transform output is xml that rades does not read"),
        }
    }
}

impl Unevaluable {
    /// The algorithm URI of the transform rades does not run, if that is why.
    pub(crate) fn unsupported_transform(&self) -> Option<&str> {
        match self {
            Self::UnknownTransform(algorithm) | Self::Refused(algorithm) => Some(algorithm),
            Self::UnknownXPath { algorithm, .. } => Some(algorithm),
            Self::EnvelopedAfterOctets => Some(ENVELOPED),
            _ => None,
        }
    }
}
