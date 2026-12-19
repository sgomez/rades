//! Why a JSON text is refused.

use std::fmt;

/// Why rades refused a JSON text.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum JsonError {
    /// The text is not RFC 8259 JSON.
    Malformed {
        /// The byte of the text where reading stopped.
        offset: usize,
        /// What is wrong there.
        reason: &'static str,
    },
    /// An object names the same member twice, which readers could resolve differently.
    DuplicateMember {
        /// The byte of the text where the second name starts.
        offset: usize,
        /// The name.
        name: String,
    },
    /// The text nests deeper than rades reads.
    TooDeep {
        /// The byte of the text where the limit is passed.
        offset: usize,
    },
}

impl fmt::Display for JsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed { offset, reason } => {
                write!(f, "malformed json at offset {offset}: {reason}")
            }
            Self::DuplicateMember { offset, name } => {
                write!(f, "json member {name:?} repeated at offset {offset}")
            }
            Self::TooDeep { offset } => write!(f, "json nests too deep at offset {offset}"),
        }
    }
}

impl std::error::Error for JsonError {}
