//! Why an XML is refused.

use std::fmt;

/// Why rades refused an XML.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum XmlError {
    /// The file is not well-formed XML 1.0, or not namespace-well-formed.
    Malformed {
        /// The byte of the file where reading stopped.
        offset: usize,
        /// What is wrong there.
        reason: &'static str,
    },
    /// The file has a document type declaration, which could change what is signed.
    Doctype {
        /// The byte of the file where it starts.
        offset: usize,
    },
    /// The XML declaration names a version other than 1.0.
    Version(String),
    /// The file is in an encoding other than UTF-8, UTF-16, US-ASCII, ISO-8859-1, ISO-8859-2,
    /// ISO-8859-15 and windows-1252.
    UnsupportedEncoding(String),
    /// The encoding declared contradicts the byte order mark, or its absence.
    EncodingMismatch {
        /// The encoding the XML declaration names.
        declared: String,
        /// What the file starts with.
        found: &'static str,
    },
    /// A namespace name is not an absolute URI.
    RelativeNamespace(String),
    /// The file exceeds one of the fixed limits that protect from hostile files.
    Limit(&'static str),
}

impl fmt::Display for XmlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed { offset, reason } => {
                write!(f, "malformed xml at offset {offset}: {reason}")
            }
            Self::Doctype { offset } => {
                write!(f, "document type declaration at offset {offset}")
            }
            Self::Version(version) => write!(f, "xml version {version} is not supported"),
            Self::UnsupportedEncoding(encoding) => {
                write!(f, "encoding {encoding} is not supported")
            }
            Self::EncodingMismatch { declared, found } => {
                write!(f, "encoding {declared} is declared after {found}")
            }
            Self::RelativeNamespace(uri) => {
                write!(f, "namespace name {uri:?} is not an absolute uri")
            }
            Self::Limit(what) => write!(f, "xml exceeds the limit on {what}"),
        }
    }
}

impl std::error::Error for XmlError {}
