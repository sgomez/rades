//! The findings of validation, from which the verdict is derived.

use std::time::Duration;

use der::asn1::ObjectIdentifier;

use crate::RevocationReason;
use crate::pades::{CertificationLevel, Change, PdfError};

/// A fact about one signature, countersignature or time stamp, judged at a stated time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    kind: FindingKind,
    judged_at: JudgedAt,
}

impl Finding {
    pub(crate) fn new(kind: FindingKind, judged_at: JudgedAt) -> Self {
        Self { kind, judged_at }
    }

    /// What was found.
    #[must_use]
    pub fn kind(&self) -> &FindingKind {
        &self.kind
    }

    /// The time it holds at.
    #[must_use]
    pub fn judged_at(&self) -> JudgedAt {
        self.judged_at
    }
}

/// The time a finding is judged at, since the Unix epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum JudgedAt {
    /// The current time of the [`Context`](super::Context).
    Now(Duration),
    /// The time the signer claims to have signed at.
    ClaimedSigningTime(Duration),
    /// The [`BestSignatureTime`](super::BestSignatureTime) of the signature.
    BestSignatureTime(Duration),
    /// The `genTime` of a time stamp, which is only a claim unless its own verdict is
    /// [`TotalPassed`](super::Indication::TotalPassed).
    TimeStamp(Duration),
}

/// What a finding says.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum FindingKind {
    /// No chain reaches one of the trust anchors of the context, if it has any.
    NoCertificateChainFound,
    /// Building the chains and checking their revocation took more than the limit for a whole input,
    /// so whether one reaches a trust anchor, and which, is not known.
    ChainWorkLimitReached,
    /// A certificate of the chain breaks a rule of path validation (RFC 5280, section 6.1).
    /// Reported only if every chain that reaches a trust anchor has a fault, for the shortest one.
    PathFault {
        /// The [`sha256`](crate::Certificate::sha256) of the certificate.
        certificate: [u8; 32],
        /// The rule.
        rule: PathRule,
    },
    /// No acceptable revocation data says whether a certificate of the chain was revoked. One with
    /// `noRevAvail` or `valassured-ST-certs` needs none.
    RevocationDataMissing {
        /// The [`sha256`](crate::Certificate::sha256) of the certificate.
        certificate: [u8; 32],
    },
    /// Revocation data about a certificate of the chain that counts as if it had not been given.
    RevocationDataRejected {
        /// The [`sha256`](crate::Certificate::sha256) of the certificate.
        certificate: [u8; 32],
        /// The [`sha256`](crate::Crl::sha256) of the data.
        data: [u8; 32],
        /// Why it is not acceptable.
        fault: RevocationDataFault,
    },
    /// The revocation data that decides for a certificate of the chain is too old: `nextUpdate` has
    /// come or, without one, 24 hours have passed. Data that revokes it counts however old it is.
    RevocationDataNotFresh {
        /// The [`sha256`](crate::Certificate::sha256) of the certificate.
        certificate: [u8; 32],
        /// The [`sha256`](crate::Crl::sha256) of the data.
        data: [u8; 32],
        /// When newer data was due, since the Unix epoch; `None` if the data does not say.
        next_update: Option<Duration>,
    },
    /// The certificate of who issued the revocation data that decides for a certificate of the chain
    /// is not valid at the time judged, though it was when it issued the data.
    RevocationIssuerOutsideValidity {
        /// The [`sha256`](crate::Certificate::sha256) of the certificate of the chain.
        certificate: [u8; 32],
        /// The [`sha256`](crate::Crl::sha256) of the data.
        data: [u8; 32],
        /// The [`sha256`](crate::Certificate::sha256) of the certificate of its issuer.
        issuer: [u8; 32],
    },
    /// A certificate of the chain was revoked by the time judged, or is one of a CA on hold.
    CertificateRevoked {
        /// The [`sha256`](crate::Certificate::sha256) of the certificate.
        certificate: [u8; 32],
        /// When, since the Unix epoch.
        time: Duration,
        /// Why, `None` if the data does not say.
        reason: Option<RevocationReason>,
    },
    /// The certificate of the signer or the TSA is on hold, which may be lifted.
    CertificateOnHold {
        /// The [`sha256`](crate::Certificate::sha256) of the certificate.
        certificate: [u8; 32],
        /// Since when, since the Unix epoch.
        since: Duration,
    },
    /// The signature lacks what verifying it needs.
    FormatFailure {
        /// What it lacks.
        fault: FormatFault,
    },
    /// No certificate matches the signer's identifier or its signed certificate digest.
    NoSigningCertificateFound,
    /// The `IssuerSerial` of the signing-certificate reference does not name the certificate
    /// whose digest it carries.
    IssuerSerialMismatch,
    /// The issuer and serial number in the `kid` of a JWS are not those of the signing certificate.
    KeyIdentifierMismatch,
    /// No signed attribute references the signing certificate.
    NoSigningCertificateReference,
    /// More than one signed attribute references the signing certificate.
    SeveralSigningCertificateReferences,
    /// The signed object is not in the signature nor in the context, so its digest was not checked.
    /// With [`Content`](SignedObject::Content), also an XML signature with no reference to any.
    SignedDataNotFound {
        /// The missing object.
        object: SignedObject,
    },
    /// The signature does not carry the digest of the signed object.
    HashFailure {
        /// The object whose digest differs.
        object: SignedObject,
    },
    /// What was signed takes more work than what came before it left of the limit for a whole
    /// document, or for all the XML files of a container, so it was not checked. In an ASiC-E, also
    /// a signer that the findings of its `ASiCManifest` no longer fit in the report of.
    WorkLimitReached {
        /// The object that was not checked.
        object: SignedObject,
    },
    /// A member of a signed `ds:Manifest` whose content was not given, so it was not checked.
    /// The members of a manifest inside a manifest are not checked, and have no finding.
    ManifestMemberNotGiven {
        /// The member.
        object: SignedObject,
    },
    /// The signature value does not verify with the signing certificate's key.
    SigCryptoFailure,
    /// The signature does not say when it was made.
    NoClaimedSigningTime,
    /// The claimed signing time is outside the validity of the signing certificate.
    ClaimedSigningTimeOutsideCertificate,
    /// The time judged is outside the validity of the certificate of the signer or the TSA: the
    /// current time or, if the caller vouches for one before that validity, the best-signature-time.
    OutsideCertificateValidity,
    /// The certificate of the TSA is not one for time stamping only: it needs exactly one extended
    /// key usage, critical, `id-kp-timeStamping` (RFC 3161, section 2.3).
    NotTimeStampingCertificate,
    /// The `tsa` name of the time stamp is not one of its certificate's.
    TsaNameMismatch,
    /// A content time stamp says it was made after a signature time stamp, or after a later document
    /// time stamp that passed, by more than their accuracies allow (RFC 3161, section 2.4.2); judged
    /// at its `genTime`.
    TimestampOrderFailure {
        /// The `genTime` of the signature or document time stamp.
        signature_gen_time: Duration,
    },
    /// The signing certificate had expired at the `genTime` of a content time stamp, which is
    /// before the signature.
    ExpiredBeforeContentTimeStamp,
    /// The signing certificate had been revoked before the `genTime` of a content time stamp, which is
    /// before the signature.
    RevokedBeforeContentTimeStamp {
        /// When it was revoked, since the Unix epoch.
        revocation_time: Duration,
    },
    /// The signing certificate was not yet valid at the `genTime` of a signature time stamp, or of a
    /// later document time stamp that passed, which is after the signature.
    NotYetValidAtSignatureTimeStamp,
    /// The Ed25519 key of the signing certificate is of small order: values that verify with it can
    /// be made without a private key.
    WeakKey,
    /// An algorithm or key size that TS 119 312 does not hold reliable at the time judged.
    WeakAlgorithm {
        /// What the algorithm protects.
        material: Material,
        /// The name of the hash function, or `RSA` when it is the key.
        algorithm: String,
        /// The length of the RSA modulus in bits, `None` for a hash function. Of the key of a
        /// certificate's issuer only its bytes are known, so it is a multiple of 8.
        key_size: Option<usize>,
        /// The last day it was reliable, at 00:00 UTC since the Unix epoch; `None` for a key too
        /// short to have one.
        end_date: Option<Duration>,
    },
    /// An algorithm rades does not compute, so what it protects was not checked.
    UnsupportedAlgorithm {
        /// What the algorithm protects.
        material: Material,
        /// The object identifier of the algorithm, or of the key or curve; in a JWS, the name it is
        /// written with, empty without `alg`; in XML, its URI, empty without one.
        algorithm: String,
    },
    /// A change after a signature or document time stamp of a PDF that its limits do not allow
    /// (ISO 32000-1, section 12.8.2.2).
    ChangeNotAllowed {
        /// The revision that made it, as an index into
        /// [`Document::revisions_after_signing`](crate::pades::Document::revisions_after_signing).
        revision: usize,
        /// The change.
        change: Change,
        /// The rule it breaks.
        rule: ChangeRule,
    },
    /// A later revision of the PDF could not be analysed, so what it changed is not known. That of a
    /// signature itself counts if what came after it cannot be told from what it signed.
    RevisionNotAnalysed {
        /// The revision, as an index into
        /// [`Document::revisions_after_signing`](crate::pades::Document::revisions_after_signing),
        /// which says why.
        revision: usize,
    },
    /// A field lock of the signature that cannot be read, so no change is held against it.
    LockUnreadable {
        /// What is wrong with the `/Lock` of its field or with its `FieldMDP`.
        error: PdfError,
    },
}

/// The rule that a [`FindingKind::PathFault`] breaks. None is asked of a trust anchor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PathRule {
    /// The certificate of a CA is valid at the time judged.
    CaValidity,
    /// The certificate of a CA says that it is one, in its `basicConstraints`.
    BasicConstraints,
    /// No more CAs come below one than its `pathLenConstraint` allows, not counting
    /// self-issued certificates.
    PathLength,
    /// The `keyUsage` of a CA, if it has one, has `keyCertSign`.
    KeyCertSign,
    /// No certificate has a critical extension that rades does not process, nor a critical
    /// `certificatePolicies` with a qualifier that RFC 5280 does not define.
    CriticalExtension {
        /// The one that it has.
        extension: ObjectIdentifier,
    },
    /// An extension about names or policies can be read, and a certificate has it once.
    MalformedExtension {
        /// The one that cannot be read.
        extension: ObjectIdentifier,
    },
    /// The directory names of a certificate are all within subtrees that the `nameConstraints` of
    /// each CA above permits.
    PermittedNames,
    /// None of the directory names of a certificate is within a subtree that the `nameConstraints`
    /// of a CA above excludes.
    ExcludedNames,
    /// No CA above a certificate constrains another form of name that it has: rades only processes
    /// directory names, and those without distances.
    UnprocessedNameConstraint,
    /// If a certificate of the chain requires an explicit policy, one is valid for every
    /// certificate. The one at fault is the first, from the trust anchor, up to which none is.
    /// Policies are not mapped, so one that a CA maps to another is no longer valid below it.
    ExplicitPolicy,
    /// No CA maps `anyPolicy` to a policy nor a policy to it.
    AnyPolicyMapped,
    /// The certificate of a CA has no `noRevAvail` (RFC 9608).
    NoRevAvailInCa,
    /// No certificate has `noRevAvail` and says where its CRL or OCSP responder is (RFC 9608).
    NoRevAvailWithRevocationPointer,
}

/// Why the data of a [`FindingKind::RevocationDataRejected`] is not acceptable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RevocationDataFault {
    /// Its signature does not verify with the key that issued the certificate.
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
    /// (`expiredCertsOnCRL`).
    CertificateExpired,
    /// A delta CRL, which has only the changes since another.
    Delta,
    /// An indirect CRL, which may list certificates of other issuers.
    Indirect,
    /// A CRL for only some revocation reasons (`onlySomeReasons`).
    SomeReasons,
    /// Its issuing distribution point does not cover the certificate.
    Scope,
    /// It has a critical extension that rades does not process, in the CRL or in an entry.
    CriticalExtension {
        /// The one that it has.
        extension: ObjectIdentifier,
    },
}

/// The rule that a [`FindingKind::ChangeNotAllowed`] breaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ChangeRule {
    /// The certification that the signature had in its own revision; a level that the standard does
    /// not define is judged as [`NoChanges`](CertificationLevel::NoChanges).
    Certification(CertificationLevel),
    /// What a later revision may change when the signature does not certify: the same as after a
    /// certification at [`Annotations`](CertificationLevel::Annotations).
    General,
    /// A lock of the signature: the `/Lock` of its field or one of its `FieldMDP` reaches the field
    /// that changed, or the `/P` of the `/Lock` does not allow the change.
    Lock,
}

/// What a [`FindingKind::FormatFailure`] is about.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum FormatFault {
    /// Signed attributes without `message-digest`.
    MissingMessageDigest,
    /// A signer's signed attributes without `content-type`.
    MissingContentType,
    /// A time-stamp attribute or document time stamp that is not a `SignedData` of one signer over a
    /// `TSTInfo` (RFC 3161, section 2.4.2).
    NotTimeStampToken,
    /// The CMS of a PDF signature that does not have exactly one `SignerInfo` (EN 319 142-1,
    /// section 4.1).
    NotOneSigner,
    /// A `/ByteRange` that is malformed or leaves out more of the revision than the `/Contents`
    /// (ISO 32000-1, section 12.8.1).
    InvalidByteRange,
    /// A signature file of an ASiC-E that no `ASiCManifest` names (EN 319 162-1).
    MissingAsicManifest,
    /// An `ASiCManifest` that lacks what EN 319 162-1, section A.4, asks for, or lists one file twice.
    NonconformantAsicManifest {
        /// The name of the manifest in the container.
        name: String,
    },
    /// Several `ASiCManifest`s that name the same signature file, so which one it signs is ambiguous.
    SeveralAsicManifests,
    /// A `ds:Reference` to an identifier that several elements have, so which one was signed is not
    /// known.
    RepeatedIdentifier {
        /// The URI of the reference, as written.
        uri: String,
    },
    /// A XAdES signature file of an ASiC-E without `META-INF/manifest.xml` (EN 319 162-1).
    MissingManifest,
}

/// What a signature signs.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SignedObject {
    /// The signed content, attached or detached.
    Content,
    /// The signature value a countersignature covers.
    CountersignedValue,
    /// A document the `sigD` of a JWS names, what a `ds:Reference` of an XML signature points at, or
    /// a file an `ASiCManifest` lists.
    Reference {
        /// Its URI, as written.
        uri: String,
    },
    /// The `ds:SignedInfo` of an XML signature, which its value is over.
    SignedInfo,
    /// The protected header and the payload of a JWS. No digest of them is carried apart from the
    /// signature value, so its [`HashFailure`](FindingKind::HashFailure) comes with a
    /// [`SigCryptoFailure`](FindingKind::SigCryptoFailure): either may be what changed.
    SigningInput,
    /// The signature value a signature time stamp covers.
    SignatureValue,
    /// The `TSTInfo` of a time stamp, which its TSA signs.
    TimeStampInfo,
}

/// What an algorithm protects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Material {
    /// The signature value.
    SignatureValue,
    /// The digest of the signed object.
    MessageDigest,
    /// A transform between the signed object and its digest, which was not checked. For an `XPath`
    /// rades does not evaluate, the algorithm is that of the filter.
    Transform,
    /// The digest that references the signing certificate.
    SigningCertificateReference,
    /// The digest a time stamp is over, judged at its `genTime`.
    TimeStampImprint,
    /// The signature of its issuer on the certificate of the signer or the TSA, unless that is a
    /// trust anchor.
    SigningCertificateSignature,
    /// The signature on the revocation data used for a certificate of the chain.
    RevocationDataSignature {
        /// The [`sha256`](crate::Crl::sha256) of the data.
        data: [u8; 32],
    },
    /// The signature of its issuer on the certificate of a CA of the chain, except the trust anchor.
    CaCertificateSignature {
        /// The [`sha256`](crate::Certificate::sha256) of the certificate of the CA.
        certificate: [u8; 32],
    },
}
