//! What a signature breaks of TS 119 182-1 while still being a JWS.

use std::fmt;

/// A fault of a signature against TS 119 182-1 or a JWS SHOULD, which RFC 7515 lets it open with.
///
/// A signature with defects is read, never co-signed, countersigned or augmented.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Defect {
    /// `crit` is not an array.
    CritNotArray,
    /// `crit` is an empty array.
    CritEmpty,
    /// An entry of `crit` is not a string.
    CritEntryNotString,
    /// `crit` names a header twice.
    CritRepeated(String),
    /// `crit` names a header that RFC 7515 or RFC 7518 registers.
    CritRegistered(String),
    /// `crit` names a header the JWS does not have.
    CritAbsent(String),
    /// A header that has to be in `crit` is not.
    NotCritical(String),
    /// A signed header of TS 119 182-1 is in the unprotected header.
    Unprotected(String),
    /// Neither `iat` nor `sigT`.
    NoSigningTime,
    /// Both `iat` and `sigT`.
    IatAndSigT,
    /// More than one of `x5t#S256`, `x5t#o` and `sigX5ts`.
    SeveralCertificateReferences,
    /// A header rades knows is not as TS 119 182-1 writes it; its bytes stay readable raw.
    Malformed {
        /// The header.
        header: String,
        /// What is wrong.
        reason: &'static str,
    },
    /// `etsiU` is not an array.
    EtsiUNotArray,
    /// `etsiU` is an empty array.
    EtsiUEmpty,
    /// `etsiU` mixes base64url and clear components.
    EtsiUMixed,
    /// An `etsiU` component is not an object of one member, or its value is not as written by
    /// TS 119 182-1.
    Component {
        /// Its position in `etsiU`, from 0.
        index: usize,
        /// What is wrong.
        reason: &'static str,
    },
}

impl fmt::Display for Defect {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CritNotArray => f.write_str("crit is not an array"),
            Self::CritEmpty => f.write_str("crit is empty"),
            Self::CritEntryNotString => f.write_str("crit has an entry that is not a string"),
            Self::CritRepeated(name) => write!(f, "crit names {name} twice"),
            Self::CritRegistered(name) => write!(f, "crit names the registered header {name}"),
            Self::CritAbsent(name) => write!(f, "crit names {name}, which the jws does not have"),
            Self::NotCritical(name) => write!(f, "{name} is not in crit"),
            Self::Unprotected(name) => write!(f, "{name} is not in the protected header"),
            Self::NoSigningTime => f.write_str("neither iat nor sigT"),
            Self::IatAndSigT => f.write_str("both iat and sigT"),
            Self::SeveralCertificateReferences => {
                f.write_str("more than one of x5t#S256, x5t#o and sigX5ts")
            }
            Self::Malformed { header, reason } => write!(f, "malformed {header}: {reason}"),
            Self::EtsiUNotArray => f.write_str("etsiU is not an array"),
            Self::EtsiUEmpty => f.write_str("etsiU is empty"),
            Self::EtsiUMixed => f.write_str("etsiU mixes base64url and clear components"),
            Self::Component { index, reason } => {
                write!(f, "etsiU component {index}: {reason}")
            }
        }
    }
}
