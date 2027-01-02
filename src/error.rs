//! The crate's error type.

mod display;

use crate::asic::{AsicError, ZipError};
use crate::ocsp::OcspError;
use crate::pades::PdfError;
use crate::time_stamp::TimeStampError;
use crate::xades::XmlError;
use crate::{DigestAlgorithm, PolicyHashAlgorithm, SignatureAlgorithm};

/// Why rades could not produce or read a signature or a time stamp.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The certificate is not a DER or PEM X.509 certificate.
    InvalidCertificate(String),
    /// The bytes are not a CRL.
    InvalidCrl(String),
    /// The signature algorithm does not fit the certificate's key.
    AlgorithmMismatch {
        /// The algorithm the caller named.
        algorithm: SignatureAlgorithm,
        /// The certificate's key type.
        key: String,
    },
    /// Raw PKCS#1 needs an RSA key.
    NotRsaKey {
        /// The certificate's key type.
        key: String,
    },
    /// The signing time cannot be encoded.
    SigningTimeOutOfRange,
    /// The number of signature values differs from the number of data to sign.
    SignatureValueCount {
        /// Data to sign in the pending signature.
        expected: usize,
        /// Signature values handed back.
        actual: usize,
    },
    /// An RSA signature value is not as long as the key's modulus, or an Ed25519 one is not 64
    /// bytes long.
    SignatureValueLength {
        /// Modulus or Ed25519 signature length in bytes.
        expected: usize,
        /// Signature value length in bytes.
        actual: usize,
    },
    /// The certificate's EC key is on a curve other than P-256, P-384 or P-521.
    UnsupportedCurve {
        /// The curve's object identifier.
        curve: String,
    },
    /// An ECDSA signature value is not an `ECDSA-Sig-Value` within the curve's order size.
    InvalidEcdsaSignature(String),
    /// A digest algorithm past its TS 119 312 end date is not in the legacy list of the options.
    LegacyDigestAlgorithm {
        /// The algorithm the caller named.
        algorithm: DigestAlgorithm,
    },
    /// `x5t#o` was asked for with SHA-1, which `JAdES` does not sign with.
    JwsCertificateDigestIsSha1,
    /// A precomputed digest is not as long as its algorithm's output.
    DigestLength {
        /// The algorithm the caller named.
        algorithm: DigestAlgorithm,
        /// Output length in bytes.
        expected: usize,
        /// Digest length in bytes.
        actual: usize,
    },
    /// A precomputed digest's algorithm is not the signature algorithm's.
    DigestAlgorithmMismatch {
        /// The algorithm that produced the digest.
        given: DigestAlgorithm,
        /// The signature algorithm's digest algorithm.
        expected: DigestAlgorithm,
    },
    /// A signature policy hash is not as long as its algorithm's output.
    PolicyHashLength {
        /// The algorithm the caller named.
        algorithm: PolicyHashAlgorithm,
        /// Output length in bytes.
        expected: usize,
        /// Hash length in bytes.
        actual: usize,
    },
    /// A signature policy named by a URI alone, which CAdES and PAdES cannot write.
    PolicyWithoutOid,
    /// A policy notice text is not between 1 and 200 characters long.
    PolicyNoticeTextLength {
        /// Text length in characters.
        actual: usize,
    },
    /// The signature algorithm has no identifier in XML Signature.
    NoXmlSignatureMethod {
        /// The algorithm the caller named.
        algorithm: SignatureAlgorithm,
    },
    /// The signature algorithm has no `alg` in JSON Web Algorithms (RFC 7518).
    NoJwsAlgorithm {
        /// The algorithm the caller named.
        algorithm: SignatureAlgorithm,
    },
    /// The format hashes with the signature algorithm's digest, and the scheme signs the message
    /// itself, as Ed25519 does.
    AlgorithmNotInFormat {
        /// The algorithm the caller named.
        algorithm: SignatureAlgorithm,
        /// The format, such as `CAdES`.
        format: &'static str,
    },
    /// The scheme signs the message itself, as Ed25519 does, so there is no digest to sign.
    AlgorithmWithoutDigest {
        /// The algorithm of the data to sign.
        algorithm: SignatureAlgorithm,
    },
    /// The `ES*` identifier of the signature algorithm names another curve than the key's.
    JwsCurveMismatch {
        /// The identifier, such as `ES256`.
        identifier: &'static str,
        /// The curve of the certificate's key, such as `P-384`.
        curve: &'static str,
    },
    /// A JSON text is not strict RFC 8259: invalid UTF-8, a byte order mark, a duplicate member,
    /// bytes after the value, or nesting too deep.
    Json {
        /// The byte of the JSON text where reading stopped: the JWS, or the decoded header or
        /// `etsiU` component that holds the fault.
        offset: usize,
        /// What is wrong there.
        reason: &'static str,
    },
    /// The bytes are not a JWS in any serialization of RFC 7515.
    MalformedJws {
        /// What is wrong.
        reason: &'static str,
    },
    /// A part of a JWS is not unpadded, canonical base64url.
    InvalidBase64Url {
        /// The part, such as `protected` or `etsiU component`.
        part: &'static str,
    },
    /// `crit` names a header parameter rades does not understand (RFC 7515, section 4.1.11).
    UnknownCritical {
        /// The name.
        name: String,
    },
    /// A header parameter is in both the protected and the unprotected header.
    RepeatedHeaderParameter {
        /// The name.
        name: String,
    },
    /// A commitment type with qualifiers cannot be written in `srCms`: its qualifiers are DER, and
    /// TS 119 182-1 defines JSON ones.
    JwsCommitmentQualifier,
    /// `x5t#o` was asked with SHA-256, which TS 119 182-1 reserves to `x5t#S256`.
    JwsCertificateDigestIsSha256,
    /// An unencoded payload in a compact JWS has a period, which would split it (RFC 7797,
    /// section 5.2).
    UnencodedPayloadWithPeriod,
    /// An unencoded payload carried in a JWS is not UTF-8, so no JWS text holds it (RFC 7797,
    /// section 5.2).
    UnencodedPayloadNotUtf8,
    /// A `sigD` names no document.
    SigDWithoutReferences,
    /// `cty` was asked with `sigD`, which TS 119 182-1 section 5.1.3 forbids.
    ContentTypeWithSigD,
    /// `adoTst` was asked with `sigD`, whose documents the JWS payload does not carry.
    ContentTimeStampWithSigD,
    /// The JWS payload is not a JSON string.
    NonStringPayload,
    /// A compact JWS has no unprotected header, which the attribute needs.
    UnprotectedHeaderInCompact {
        /// The header parameter or `etsiU` component, such as `sigPSt`.
        attribute: &'static str,
    },
    /// `JAdES` has no `digAlg` identifier for the hash algorithm of a signature policy.
    PolicyHashNotInJades {
        /// The algorithm of the policy's hash.
        algorithm: PolicyHashAlgorithm,
    },
    /// A signature policy qualifier that `JAdES` cannot write.
    PolicyQualifierNotInJades {
        /// The qualifier, such as `SPUserNotice`.
        qualifier: &'static str,
    },
    /// A signature of the JWS breaks TS 119 182-1, so rades does not build on it.
    DefectiveSignature {
        /// Its position in the JWS.
        signature: usize,
        /// Its first defect.
        defect: crate::jades::Defect,
    },
    /// A signature of the JWS has an `HttpHeaders` `sigD`, which rades does not understand.
    HttpHeadersSigD {
        /// Its position in the JWS.
        signature: usize,
    },
    /// The `sigD` of the JWS is not one rades reads, so its documents cannot be signed again.
    UnreadableSigD,
    /// The detached content given is not as many documents as the JWS signs.
    DetachedContentCount {
        /// Documents the JWS signs.
        expected: usize,
        /// Documents given.
        actual: usize,
    },
    /// A document given does not match its hash in `sigD`.
    SigDHashMismatch {
        /// Its position in `pars`.
        index: usize,
    },
    /// The options ask for an unencoded payload, and the JWS payload is base64url-encoded.
    UnencodedPayloadMismatch,
    /// A canonicalization with comments, which rades never creates.
    CanonicalizationWithComments,
    /// An ancestor of what is signed carries an `xml:` attribute that the canonicalization
    /// inherits, which Santuario-based verifiers canonicalize differently.
    InheritedXmlAttribute {
        /// Its name, such as `xml:lang`.
        attribute: String,
    },
    /// The document already holds a signature, which signing it again could break.
    AlreadySigned,
    /// The root is not a `Facturae` element of a version the `FacturaE` recipe signs.
    NotFacturae,
    /// The invoice is of a `FacturaE` version that `FACe` no longer takes.
    FacturaeVersionRefused {
        /// The version, such as `3.1`.
        version: &'static str,
    },
    /// The `FacturaE` recipe signs only with the algorithms of XML Signature the policy cites.
    FacturaeAlgorithm {
        /// The algorithm the caller named.
        algorithm: SignatureAlgorithm,
    },
    /// Co-signing an enveloped signature needs one whose reference covers the whole document.
    NoEnvelopedSignature,
    /// No element has the identifier named.
    IdentifierMissing(String),
    /// More than one element has the identifier named.
    IdentifierRepeated(String),
    /// The signature would be inside what it signs.
    SignatureInsideSigned,
    /// The insertion point is empty and is not the root.
    EmptyInsertionPoint(String),
    /// This packaging has no insertion point.
    InsertionPointNotSupported,
    /// No signature references the element to co-sign.
    NoInternallyDetachedSignature,
    /// The element to sign or to hold the signature is in a signature.
    TargetInsideSignature,
    /// An addition would change what a reference of an earlier signature covers.
    EarlierSignatureBroken {
        /// The earlier signature, from 1 in document order.
        signature: usize,
        /// Its reference, from 1 in `ds:SignedInfo` order.
        reference: usize,
    },
    /// rades cannot tell whether an addition changes what a reference of an earlier signature
    /// covers.
    EarlierReferenceUnevaluable {
        /// The earlier signature, from 1 in document order.
        signature: usize,
        /// Its reference, from 1 in `ds:SignedInfo` order.
        reference: usize,
        /// Why the reference cannot be evaluated.
        reason: String,
    },
    /// The signature has no XAdES 1.3.2 `QualifyingProperties` to hold an unsigned property.
    NoQualifyingProperties,
    /// The signature has no `ds:SignatureValue`.
    NoSignatureValue,
    /// rades would insert into an element written as an empty-element tag, which it does not
    /// write again.
    EmptyElement {
        /// Its name, as written.
        element: String,
    },
    /// An earlier signature's `ds:SignedInfo` would canonicalize differently after an addition.
    EarlierSignedInfoBroken {
        /// The earlier signature, from 1 in document order.
        signature: usize,
    },
    /// An earlier signature's `ds:SignedInfo` names a canonicalization rades does not know.
    EarlierSignedInfoUnevaluable {
        /// The earlier signature, from 1 in document order.
        signature: usize,
        /// The algorithm URI of its canonicalization.
        method: String,
    },
    /// Co-signing an enveloping signature needs one whose references point at its `ds:Object`s.
    NoEnvelopingSignature,
    /// Co-signing a detached signature needs one whose references all point outside the document.
    NoDetachedSignature,
    /// A co-signature of a detached signature has to reference the same URIs as the signature.
    DetachedContentMismatch,
    /// A new root may not declare a default namespace, which the signed content would inherit.
    DefaultNamespaceRoot,
    /// A new root that is not one element name, with its namespace if it has a prefix.
    InvalidRoot {
        /// The name given.
        name: String,
    },
    /// The document's root already holds the signatures and is not the root named.
    RootMismatch {
        /// The qualified name of the document's root.
        found: String,
    },
    /// A signature with no signed object.
    NoSignedObjects,
    /// A detached reference whose URI is empty or points inside the signature's own document.
    NotAnExternalUri,
    /// A commitment type named by a URI alone, which CAdES and PAdES cannot write.
    CommitmentTypeWithoutOid,
    /// More than one commitment type for a CAdES or PAdES signer, whose format allows one
    /// (EN 319 122-1, section 5.2.3).
    SeveralCommitmentTypes,
    /// A commitment type named by an OID alone, which XAdES cannot write.
    CommitmentTypeWithoutUri,
    /// A commitment qualifier, which XAdES does not write.
    CommitmentQualifierInXades,
    /// A commitment type names a signed data object at a position the signature has none at.
    CommitmentObjectOutOfRange {
        /// The position given.
        position: usize,
        /// How many signed data objects the signature has.
        objects: usize,
    },
    /// A commitment type names the same signed data object twice.
    CommitmentObjectRepeated {
        /// The position given twice.
        position: usize,
    },
    /// The AGE 1.9 recipe signs enveloped or internally detached only.
    AgePackaging,
    /// A postal address, which the v1 `SignatureProductionPlace` of the AGE 1.9 recipe has no
    /// street for.
    AgePostalAddress,
    /// A `signer-location` has no country, locality or postal address.
    EmptySignerLocation,
    /// A postal address does not have one to six lines.
    PostalAddressLines {
        /// Lines given.
        actual: usize,
    },
    /// A postal address has more lines than the three `XAdES` has elements for.
    XadesPostalAddressLines {
        /// Lines given.
        actual: usize,
    },
    /// A text of `signer-location` or `signer-attributes-v2` is empty.
    EmptyText {
        /// What the text is, such as `country`.
        field: &'static str,
    },
    /// A `signer-attributes-v2` claims no role.
    NoClaimedRoles,
    /// A `signer-attributes-v2` holds certified attributes, signed assertions or claimed
    /// attributes that rades cannot create.
    UnsupportedSignerAttributes,
    /// The signature, or a level of its signer tree, has no signer at that position.
    SignerNotFound {
        /// The position the caller gave.
        signer: usize,
        /// Signers at that level.
        signers: usize,
    },
    /// Countersigning needs at least one target.
    NoCountersignatureTarget,
    /// The same signer is a target twice.
    RepeatedCountersignatureTarget,
    /// The new countersignature would nest deeper than rades decodes.
    CountersignatureTooDeep,
    /// The countersigned `ds:SignatureValue` has no `Id`; rades never adds one.
    SignatureValueWithoutId,
    /// Several elements have the `Id` a reference would point at.
    RepeatedId {
        /// The `Id`.
        id: String,
    },
    /// The root is a signature and cannot hold another.
    RootIsSignature,
    /// The attribute describes the content, which a countersignature does not sign.
    NotInCountersignature {
        /// The attribute the options ask for.
        attribute: &'static str,
    },
    /// The signer has no explicit signature policy, or its hash is a zero hash.
    UnknownPolicyHash,
    /// The signer already has a `signature-policy-store`.
    SignaturePolicyStorePresent,
    /// The digest of a policy document is not the hash the signer's policy carries.
    PolicyDocumentMismatch,
    /// The signature is detached and its content was not given.
    MissingContent,
    /// The content is not the one an existing signer signed.
    ContentMismatch,
    /// The content time stamp is not over the content being signed, or over a digest rades does
    /// not compute and so cannot compare.
    ContentTimeStampMismatch,
    /// The content time stamp is over another algorithm than the digest given as content.
    ContentTimeStampNeedsContent {
        /// The algorithm of the time stamp's imprint.
        stamp: String,
        /// The algorithm of the digest given.
        given: DigestAlgorithm,
    },
    /// The signed objects are known by their digests alone, so there is nothing to time-stamp.
    NoContentToTimeStamp,
    /// An individual time stamp names no signed data object.
    NoObjectsToTimeStamp,
    /// An individual time stamp names a signed data object at a position the signature has none
    /// at.
    TimeStampObjectOutOfRange {
        /// The position given.
        position: usize,
        /// How many signed data objects the signature has.
        objects: usize,
    },
    /// An individual time stamp names the same signed data object twice.
    TimeStampObjectRepeated {
        /// The position given twice.
        position: usize,
    },
    /// The signature has an archive time stamp, which a change could break.
    ArchiveTimeStamp,
    /// The bytes to decode are not a CMS signature.
    MalformedSignature(String),
    /// A decoded signature uses a broken digest algorithm.
    RejectedDigestAlgorithm(String),
    /// A time stamp cannot be used.
    TimeStamp(TimeStampError),
    /// An OCSP response cannot be used.
    Ocsp(OcspError),
    /// A PDF cannot be read.
    Pdf(PdfError),
    /// An XML cannot be read.
    Xml(XmlError),
    /// The ZIP of a container cannot be read.
    Zip(ZipError),
    /// A container cannot be opened or take an operation.
    Asic(AsicError),
    /// A DER structure could not be encoded.
    Encoding(String),
}

impl std::error::Error for Error {}

impl From<der::Error> for Error {
    fn from(error: der::Error) -> Self {
        Self::Encoding(error.to_string())
    }
}

impl From<TimeStampError> for Error {
    fn from(error: TimeStampError) -> Self {
        Self::TimeStamp(error)
    }
}

impl From<OcspError> for Error {
    fn from(error: OcspError) -> Self {
        Self::Ocsp(error)
    }
}

impl From<PdfError> for Error {
    fn from(error: PdfError) -> Self {
        Self::Pdf(error)
    }
}

impl From<XmlError> for Error {
    fn from(error: XmlError) -> Self {
        Self::Xml(error)
    }
}

impl From<ZipError> for Error {
    fn from(error: ZipError) -> Self {
        Self::Zip(error)
    }
}

impl From<AsicError> for Error {
    fn from(error: AsicError) -> Self {
        Self::Asic(error)
    }
}
