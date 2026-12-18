//! Why a container cannot take an operation.

use std::fmt;

/// Why rades could not open a container or carry out an operation on it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AsicError {
    /// An `OpenDocument` file, which is not ASiC.
    OpenDocument,
    /// The operation does not exist in this form.
    WrongForm {
        /// What was asked.
        operation: &'static str,
    },
    /// A data object name is empty, absolute, has an empty or `..` segment, is under `META-INF/`
    /// or is `mimetype`.
    InvalidName {
        /// The name.
        name: String,
    },
    /// Two data objects have the same name, compared case-insensitively.
    RepeatedName {
        /// The name.
        name: String,
    },
    /// No data object to put in the container or to sign.
    NoDataObjects,
    /// An ASiC-S holds no data object, or more than one.
    NotOneDataObject,
    /// The container has no data object with this name.
    UnknownDataObject {
        /// The name.
        name: String,
    },
    /// An ASiC-S already has its signature file.
    AlreadySigned,
    /// The container has no signature file with this name.
    UnknownSignatureFile {
        /// The name.
        name: String,
    },
    /// The signature file is not of the format the operation needs.
    WrongSignatureFile {
        /// The name.
        name: String,
    },
    /// A signature covers `META-INF/manifest.xml`, so no data object can be added.
    ManifestSigned,
    /// XAdES in a container is canonicalized with exclusive C14N only.
    NotExclusive,
    /// A CAdES content time stamp is given in its options, before phase 1.
    CadesContentTimeStamp,
}

impl fmt::Display for AsicError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OpenDocument => f.write_str("an opendocument file is not an asic container"),
            Self::WrongForm { operation } => write!(f, "{operation} is not possible in this form"),
            Self::InvalidName { name } => write!(f, "invalid data object name {name:?}"),
            Self::RepeatedName { name } => write!(f, "data object name {name:?} is repeated"),
            Self::NoDataObjects => f.write_str("no data objects"),
            Self::NotOneDataObject => f.write_str("an asic-s holds exactly one data object"),
            Self::UnknownDataObject { name } => write!(f, "no data object named {name:?}"),
            Self::AlreadySigned => f.write_str("the asic-s already has a signature file"),
            Self::UnknownSignatureFile { name } => write!(f, "no signature file named {name:?}"),
            Self::WrongSignatureFile { name } => {
                write!(f, "signature file {name:?} is not of the format asked for")
            }
            Self::ManifestSigned => {
                f.write_str("a signature covers manifest.xml, so no data object can be added")
            }
            Self::NotExclusive => f.write_str("xades in a container needs exclusive c14n"),
            Self::CadesContentTimeStamp => {
                f.write_str("a cades content time stamp is given in its options")
            }
        }
    }
}

impl std::error::Error for AsicError {}
