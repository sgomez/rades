//! Why a container cannot be opened or take an operation.

use std::fmt;

/// Why rades could not open a container or carry out an operation on it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AsicError {
    /// An `OpenDocument` file, which is not ASiC.
    OpenDocument,
    /// A data object name is empty, absolute, has an empty or `..` segment, is under `META-INF/`
    /// or is `mimetype`, or is in a subfolder of an ASiC-S.
    InvalidName {
        /// The name.
        name: String,
    },
    /// A data object name is already in the container, compared case-insensitively.
    RepeatedName {
        /// The name.
        name: String,
    },
    /// An ASiC-E is made with no data object.
    EmptyContainer,
    /// The operation does not exist in this form.
    WrongForm {
        /// What was asked.
        operation: &'static str,
    },
    /// An ASiC-S already has a signature file.
    AlreadySigned,
    /// An ASiC-S holds a time stamp, which takes no signature.
    TimeStamped,
    /// An ASiC-S holds no data object, or more than one.
    NotOneDataObject,
    /// The inner options give another MIME type than the data object's.
    MimeTypeMismatch {
        /// The one in the options.
        options: String,
        /// The data object's.
        data_object: String,
    },
    /// The XAdES options choose a canonicalization other than exclusive C14N.
    NotExclusive,
    /// A signature names no data object.
    NoDataObjects,
    /// A signature names a data object the container does not hold.
    UnknownDataObject {
        /// The name.
        name: String,
    },
    /// A signature names a data object twice.
    RepeatedDataObject {
        /// The name.
        name: String,
    },
    /// A CAdES content time stamp goes in [`cades::Options`](crate::cades::Options).
    CadesContentTimeStamp,
    /// A signature or time stamp covers `manifest.xml`, so data objects cannot be added without
    /// breaking it.
    ManifestSigned,
    /// A signature or time stamp covers a file the operation would change, which would break it.
    Covered {
        /// The file.
        name: String,
        /// The signature file that covers it, or the manifest that lists it if its `SigReference`
        /// names no file of the container.
        by: String,
    },
    /// A new XAdES signature file has an `Id` that another signature file already has.
    RepeatedId {
        /// The `Id`.
        id: String,
    },
    /// The container has no signature file of that name.
    UnknownSignatureFile {
        /// The name.
        name: String,
    },
    /// The target is not of the signature file's format, or the file holds no signature to
    /// target.
    WrongTarget {
        /// The signature file.
        name: String,
    },
    /// No signature of a XAdES signature file has this `Id`.
    UnknownSignature {
        /// The `Id`.
        id: String,
    },
    /// No signer of a CAdES signature file has the target's signature value.
    UnknownSigner,
}

impl fmt::Display for AsicError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OpenDocument => f.write_str("an opendocument file is not an asic container"),
            Self::InvalidName { name } => write!(f, "invalid data object name {name:?}"),
            Self::RepeatedName { name } => {
                write!(f, "data object name {name:?} is already in the container")
            }
            Self::EmptyContainer => f.write_str("an asic-e holds at least one data object"),
            Self::WrongForm { operation } => write!(f, "{operation} is not possible in this form"),
            Self::AlreadySigned => f.write_str("the asic-s already has a signature file"),
            Self::TimeStamped => {
                f.write_str("an asic-s that holds a time stamp takes no signature")
            }
            Self::NotOneDataObject => f.write_str("an asic-s holds exactly one data object"),
            Self::MimeTypeMismatch {
                options,
                data_object,
            } => write!(
                f,
                "mime type {options:?} in the options is not the data object's {data_object:?}"
            ),
            Self::NotExclusive => {
                f.write_str("a xades signature in a container uses exclusive c14n")
            }
            Self::NoDataObjects => f.write_str("a signature covers at least one data object"),
            Self::UnknownDataObject { name } => {
                write!(f, "no data object {name:?} in the container")
            }
            Self::RepeatedDataObject { name } => write!(f, "data object {name:?} named twice"),
            Self::CadesContentTimeStamp => {
                f.write_str("a cades content time stamp goes in the cades options")
            }
            Self::UnknownSignatureFile { name } => {
                write!(f, "no signature file {name:?} in the container")
            }
            Self::ManifestSigned => {
                f.write_str("a signature covers manifest.xml, which data objects would change")
            }
            Self::Covered { name, by } => {
                write!(
                    f,
                    "{by:?} covers {name:?}, which the operation would change"
                )
            }
            Self::RepeatedId { id } => {
                write!(f, "id {id:?} is already in another signature file")
            }
            Self::WrongTarget { name } => {
                write!(f, "the target does not fit signature file {name:?}")
            }
            Self::UnknownSignature { id } => write!(f, "no xades signature with id {id:?}"),
            Self::UnknownSigner => f.write_str("no cades signer with the target's signature value"),
        }
    }
}

impl std::error::Error for AsicError {}
