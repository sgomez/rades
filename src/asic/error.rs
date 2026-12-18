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
    /// The operation does not exist in this form.
    WrongForm {
        /// What was asked.
        operation: &'static str,
    },
    /// An ASiC-S already has a signature file.
    AlreadySigned,
    /// An ASiC-S holds no data object, or more than one.
    NotOneDataObject,
    /// The inner options give another MIME type than the data object's.
    MimeTypeMismatch {
        /// The one in the options.
        options: String,
        /// The data object's.
        data_object: String,
    },
}

impl fmt::Display for AsicError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OpenDocument => f.write_str("an opendocument file is not an asic container"),
            Self::InvalidName { name } => write!(f, "invalid data object name {name:?}"),
            Self::WrongForm { operation } => write!(f, "{operation} is not possible in this form"),
            Self::AlreadySigned => f.write_str("the asic-s already has a signature file"),
            Self::NotOneDataObject => f.write_str("an asic-s holds exactly one data object"),
            Self::MimeTypeMismatch {
                options,
                data_object,
            } => write!(
                f,
                "mime type {options:?} in the options is not the data object's {data_object:?}"
            ),
        }
    }
}

impl std::error::Error for AsicError {}
