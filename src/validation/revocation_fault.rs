//! Why revocation data does not count.

use der::asn1::ObjectIdentifier;

use super::PathRule;

/// Why the data of a [`RevocationDataRejected`](super::FindingKind::RevocationDataRejected) is not acceptable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RevocationDataFault {
    /// Its signature does not verify with the key that issued the certificate nor, in an OCSP
    /// response, with that of the responder it names.
    Signature,
    /// Its signature is of an algorithm, or with a key, that rades does not compute.
    UnsupportedAlgorithm {
        /// The algorithm, or that of the key or its curve.
        algorithm: ObjectIdentifier,
    },
    /// The CA has no `keyUsage` with `cRLSign` (RFC 10007).
    CrlSign,
    /// It was issued outside the validity of the certificate of the CA, unless that is a trust anchor.
    IssuerValidity,
    /// It was issued after the certificate expired and does not say that it still has its status
    /// (`expiredCertsOnCRL` or `archiveCutOff`).
    CertificateExpired,
    /// A delta CRL, which has only the changes since another.
    Delta,
    /// An indirect CRL, which may list certificates of other issuers.
    Indirect,
    /// A CRL for only some revocation reasons (`onlySomeReasons`).
    SomeReasons,
    /// Its issuing distribution point does not cover the certificate.
    Scope,
    /// It has a critical extension that rades does not process, in the data or in an entry.
    CriticalExtension {
        /// The one that it has.
        extension: ObjectIdentifier,
    },
    /// The OCSP responder does not know the certificate.
    UnknownStatus,
    /// Neither the CA nor any certificate of the OCSP response or the material is the responder that
    /// the response names.
    NoResponder,
    /// The responder that signed the OCSP response may not answer for the CA.
    Responder {
        /// Why not.
        fault: ResponderFault,
    },
}

/// Why an OCSP responder may not answer for the CA that issued a certificate (RFC 6960, section
/// 4.2.2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ResponderFault {
    /// That CA did not issue its certificate directly.
    Issuer,
    /// Its certificate does not have the purpose `id-kp-OCSPSigning`.
    Purpose,
    /// Its certificate breaks a rule of path validation, by itself or because of what the CA says.
    Path {
        /// The rule.
        rule: PathRule,
    },
    /// Its certificate was not valid when it signed the response.
    Validity,
    /// Its certificate is revoked or on hold.
    Revoked,
    /// Its certificate has no `ocsp-nocheck`, and no acceptable revocation data says whether it was
    /// revoked.
    StatusUnknown,
    /// Its certificate would prove its own status.
    OwnStatus,
}
