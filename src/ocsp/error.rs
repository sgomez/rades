//! Why an OCSP response is rejected.

use std::fmt;

/// Why rades rejected an OCSP response.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum OcspError {
    /// The responder answered with an error status, and so with no response.
    Refused {
        /// The `OCSPResponseStatus`.
        status: u32,
    },
    /// The bytes are not an OCSP response.
    Malformed(String),
    /// The response is not a `BasicOCSPResponse`.
    UnsupportedResponseType {
        /// The object identifier of its type.
        response_type: String,
    },
    /// The response says nothing about the certificate of the request.
    CertificateMismatch,
    /// The response has another nonce than the request's.
    NonceMismatch,
}

impl fmt::Display for OcspError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused { status } => write!(f, "ocsp request refused with status {status}"),
            Self::Malformed(reason) => write!(f, "malformed ocsp response: {reason}"),
            Self::UnsupportedResponseType { response_type } => {
                write!(f, "unsupported ocsp response type {response_type}")
            }
            Self::CertificateMismatch => {
                f.write_str("ocsp response is not about the certificate of the request")
            }
            Self::NonceMismatch => {
                f.write_str("ocsp response does not have the nonce of the request")
            }
        }
    }
}

impl std::error::Error for OcspError {}
