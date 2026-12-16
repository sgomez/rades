//! Why a XAdES signature cannot be made or changed.

use std::fmt;

use crate::xml::XmlError;

/// Why rades refused to make or change a XAdES signature.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum XadesError {
    /// The XML cannot be read or processed.
    Xml(String),
    /// The algorithm has no XML signature URI, as RSA PKCS#1 v1.5 with SHA-3.
    UnsupportedAlgorithm(String),
    /// No `ds:Signature` has this `Id`.
    SignatureNotFound(String),
    /// The signature has no XAdES 1.3.2 `QualifyingProperties`.
    NotXades(String),
    /// The countersigned `ds:SignatureValue` has no `Id` to reference it by.
    SignatureValueWithoutId,
    /// The change would break a signature already in the document.
    WouldBreak(String),
    /// Only the root may be an empty-element tag that receives content.
    EmptyElement(String),
    /// A value rades cannot write in XAdES.
    Unsupported(&'static str),
    /// The co-signature's new root is not a name without prefix.
    InvalidRootName(String),
    /// A detached reference of the co-signed signature has no document.
    MissingDetached(String),
    /// The content time stamp needs the content, not its digest.
    ContentTimeStampNeedsContent,
}

impl fmt::Display for XadesError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Xml(reason) => f.write_str(reason),
            Self::UnsupportedAlgorithm(a) => write!(f, "{a} has no xml signature uri"),
            Self::SignatureNotFound(id) => write!(f, "no signature has the id {id}"),
            Self::NotXades(id) => write!(f, "signature {id} has no xades 1.3.2 properties"),
            Self::SignatureValueWithoutId => {
                f.write_str("the countersigned signature value has no id")
            }
            Self::WouldBreak(id) => write!(f, "the change would break signature {id}"),
            Self::EmptyElement(name) => write!(f, "cannot open the empty element {name}"),
            Self::Unsupported(what) => write!(f, "not supported in xades: {what}"),
            Self::InvalidRootName(name) => write!(f, "invalid name for the new root: {name}"),
            Self::MissingDetached(uri) => write!(f, "no detached document for {uri}"),
            Self::ContentTimeStampNeedsContent => {
                f.write_str("a content time stamp needs the content, not its digest")
            }
        }
    }
}

impl From<XmlError> for crate::Error {
    fn from(error: XmlError) -> Self {
        XadesError::Xml(error.to_string()).into()
    }
}
