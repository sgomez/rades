//! The crate's error type.

use std::fmt;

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
    /// An RSA signature value is not as long as the key's modulus.
    SignatureValueLength {
        /// Modulus length in bytes.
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
    /// Co-signing an enveloped signature needs one whose reference covers the whole document.
    NoEnvelopedSignature,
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
    /// A commitment type named by an OID alone, which XAdES cannot write.
    CommitmentTypeWithoutUri,
    /// A commitment qualifier, which XAdES does not write.
    CommitmentQualifierInXades,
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
    /// The signature has an archive time stamp, which a change could break.
    ArchiveTimeStamp,
    /// The bytes to decode are not a CMS signature.
    MalformedSignature(String),
    /// A decoded signature uses a broken digest algorithm.
    RejectedDigestAlgorithm(String),
    /// A time stamp cannot be used.
    TimeStamp(TimeStampError),
    /// A PDF cannot be read.
    Pdf(PdfError),
    /// An XML cannot be read.
    Xml(XmlError),
    /// A DER structure could not be encoded.
    Encoding(String),
}

impl fmt::Display for Error {
    #[allow(clippy::too_many_lines)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidCertificate(reason) => write!(f, "invalid certificate: {reason}"),
            Self::AlgorithmMismatch { algorithm, key } => {
                write!(
                    f,
                    "signature algorithm {algorithm} does not fit the certificate's {key} key"
                )
            }
            Self::NotRsaKey { key } => {
                write!(
                    f,
                    "raw PKCS#1 needs an RSA key, the certificate has an {key} key"
                )
            }
            Self::SigningTimeOutOfRange => f.write_str("signing time out of range"),
            Self::SignatureValueCount { expected, actual } => {
                write!(f, "expected {expected} signature values, got {actual}")
            }
            Self::SignatureValueLength { expected, actual } => write!(
                f,
                "signature value is {actual} bytes long, the RSA modulus {expected}"
            ),
            Self::UnsupportedCurve { curve } => write!(
                f,
                "unsupported elliptic curve {curve}, expected P-256, P-384 or P-521"
            ),
            Self::InvalidEcdsaSignature(reason) => {
                write!(f, "malformed ecdsa signature value: {reason}")
            }
            Self::DigestLength {
                algorithm,
                expected,
                actual,
            } => write!(
                f,
                "{algorithm} digest is {actual} bytes long, expected {expected}"
            ),
            Self::DigestAlgorithmMismatch { given, expected } => write!(
                f,
                "{given} digest given, the signature algorithm digests with {expected}"
            ),
            Self::PolicyHashLength {
                algorithm,
                expected,
                actual,
            } => write!(
                f,
                "{algorithm} policy hash is {actual} bytes long, expected {expected}"
            ),
            Self::PolicyWithoutOid => f.write_str("signature policy has no object identifier"),
            Self::PolicyNoticeTextLength { actual } => write!(
                f,
                "policy notice text is {actual} characters long, expected 1 to 200"
            ),
            Self::NoXmlSignatureMethod { algorithm } => {
                write!(f, "{algorithm} has no xml signature method")
            }
            Self::CanonicalizationWithComments => {
                f.write_str("a canonicalization with comments is never created")
            }
            Self::InheritedXmlAttribute { attribute } => write!(
                f,
                "an ancestor of what is signed carries {attribute}, which the canonicalization inherits"
            ),
            Self::AlreadySigned => f.write_str("the document already holds a signature"),
            Self::NoEnvelopedSignature => {
                f.write_str("the document holds no enveloped signature to co-sign")
            }
            Self::EarlierSignatureBroken {
                signature,
                reference,
            } => write!(
                f,
                "the addition changes what reference {reference} of signature {signature} covers"
            ),
            Self::EarlierReferenceUnevaluable {
                signature,
                reference,
                reason,
            } => write!(
                f,
                "cannot tell whether the addition changes reference {reference} of signature \
                 {signature}: {reason}"
            ),
            Self::NoQualifyingProperties => {
                f.write_str("signature has no xades 1.3.2 qualifying properties")
            }
            Self::NoSignatureValue => f.write_str("signature has no signature value"),
            Self::EmptyElement { element } => {
                write!(f, "cannot insert into the empty-element tag of {element}")
            }
            Self::EarlierSignedInfoBroken { signature } => write!(
                f,
                "the addition changes the canonical signed info of signature {signature}"
            ),
            Self::EarlierSignedInfoUnevaluable { signature, method } => write!(
                f,
                "cannot canonicalize the signed info of signature {signature} with {method}"
            ),
            Self::NoEnvelopingSignature => {
                f.write_str("the document holds no enveloping signature to co-sign")
            }
            Self::NoDetachedSignature => {
                f.write_str("the document holds no detached signature to co-sign")
            }
            Self::DetachedContentMismatch => {
                f.write_str("the detached references are not those of the co-signed signature")
            }
            Self::DefaultNamespaceRoot => {
                f.write_str("a new root may not declare a default namespace")
            }
            Self::InvalidRoot { name } => write!(f, "invalid root element name {name:?}"),
            Self::RootMismatch { found } => {
                write!(f, "the signatures are already in the root {found:?}")
            }
            Self::NoSignedObjects => f.write_str("signature has no signed object"),
            Self::NotAnExternalUri => {
                f.write_str("detached reference uri is empty or points into the document")
            }
            Self::CommitmentTypeWithoutOid => {
                f.write_str("commitment type has no object identifier, which a cms signature needs")
            }
            Self::CommitmentTypeWithoutUri => {
                f.write_str("commitment type has no uri, which an xades signature needs")
            }
            Self::CommitmentQualifierInXades => {
                f.write_str("commitment qualifiers are not supported in xades")
            }
            Self::EmptySignerLocation => {
                f.write_str("signer location needs a country, a locality or a postal address")
            }
            Self::PostalAddressLines { actual } => {
                write!(f, "postal address has {actual} lines, expected 1 to 6")
            }
            Self::XadesPostalAddressLines { actual } => {
                write!(
                    f,
                    "postal address has {actual} lines, xades takes at most 3"
                )
            }
            Self::EmptyText { field } => write!(f, "{field} is empty"),
            Self::NoClaimedRoles => f.write_str("signer attributes claim no role"),
            Self::UnsupportedSignerAttributes => {
                f.write_str("signer attributes hold parts that cannot be created")
            }
            Self::SignerNotFound { signer, signers } => {
                write!(f, "no signer at position {signer}, there are {signers}")
            }
            Self::NoCountersignatureTarget => f.write_str("no signer to countersign"),
            Self::RepeatedCountersignatureTarget => {
                f.write_str("the same signer is countersigned twice")
            }
            Self::CountersignatureTooDeep => {
                f.write_str("countersignature would be nested too deep to decode")
            }
            Self::SignatureValueWithoutId => f.write_str("countersigned signature value has no id"),
            Self::RepeatedId { id } => write!(f, "several elements have id {id:?}"),
            Self::RootIsSignature => f.write_str("document root is a signature"),
            Self::NotInCountersignature { attribute } => {
                write!(f, "a countersignature cannot carry {attribute}")
            }
            Self::UnknownPolicyHash => {
                f.write_str("signer has no explicit signature policy with a known hash")
            }
            Self::SignaturePolicyStorePresent => {
                f.write_str("signer already has a signature policy store")
            }
            Self::PolicyDocumentMismatch => {
                f.write_str("policy document does not match the hash of the signer's policy")
            }
            Self::MissingContent => {
                f.write_str("signature is detached, its content or a digest of it is needed")
            }
            Self::ContentMismatch => {
                f.write_str("content does not match the message digest of an existing signer")
            }
            Self::ContentTimeStampMismatch => {
                f.write_str("content time stamp is not over the content")
            }
            Self::ContentTimeStampNeedsContent { stamp, given } => write!(
                f,
                "the content time stamp is over {stamp}, so the content is needed: a digest of it \
                 was given with {given}"
            ),
            Self::NoContentToTimeStamp => {
                f.write_str("a content time stamp needs the content, not only its digest")
            }
            Self::ArchiveTimeStamp => f.write_str("signature has an archive time stamp"),
            Self::MalformedSignature(reason) => write!(f, "malformed signature: {reason}"),
            Self::RejectedDigestAlgorithm(name) => write!(f, "rejected digest algorithm {name}"),
            Self::TimeStamp(error) => error.fmt(f),
            Self::Pdf(error) => error.fmt(f),
            Self::Xml(error) => error.fmt(f),
            Self::Encoding(reason) => write!(f, "der encoding failed: {reason}"),
        }
    }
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
