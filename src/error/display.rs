//! How each error reads.

use std::fmt;

use super::Error;

impl fmt::Display for Error {
    #[allow(clippy::too_many_lines)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidCertificate(reason) => write!(f, "invalid certificate: {reason}"),
            Self::InvalidCrl(reason) => write!(f, "invalid crl: {reason}"),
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
                "signature value is {actual} bytes long, expected {expected}"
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
            Self::LegacyDigestAlgorithm { algorithm } => {
                write!(
                    f,
                    "{algorithm} is past its end date and no legacy list allows it"
                )
            }
            Self::JwsCertificateDigestIsSha1 => f.write_str("x5t#o cannot be written with sha-1"),
            Self::NoJwsAlgorithm { algorithm } => {
                write!(f, "{algorithm} has no jws algorithm identifier")
            }
            Self::AlgorithmNotInFormat { algorithm, format } => {
                write!(f, "{format} does not sign with {algorithm}")
            }
            Self::AlgorithmWithoutDigest { algorithm } => {
                write!(f, "{algorithm} signs the message itself, not a digest")
            }
            Self::JwsCurveMismatch { identifier, curve } => {
                write!(f, "{identifier} does not sign with a key on {curve}")
            }
            Self::Json { offset, reason } => write!(f, "invalid json at byte {offset}: {reason}"),
            Self::UnprotectedHeaderInCompact { attribute } => {
                write!(f, "a compact jws has no unprotected header for {attribute}")
            }
            Self::PolicyHashNotInJades { algorithm } => {
                write!(
                    f,
                    "jades has no identifier for the {algorithm} hash of a policy"
                )
            }
            Self::PolicyQualifierNotInJades { qualifier } => {
                write!(f, "jades cannot write the {qualifier} policy qualifier")
            }
            Self::MalformedJws { reason } => write!(f, "malformed jws: {reason}"),
            Self::InvalidBase64Url { part } => write!(f, "{part} is not strict base64url"),
            Self::UnknownCritical { name } => {
                write!(f, "crit names {name}, which rades does not understand")
            }
            Self::RepeatedHeaderParameter { name } => {
                write!(
                    f,
                    "header parameter {name} is both protected and unprotected"
                )
            }
            Self::JwsCommitmentQualifier => {
                f.write_str("a commitment type with qualifiers cannot be written in a jws")
            }
            Self::JwsCertificateDigestIsSha256 => {
                f.write_str("x5t#o cannot use sha-256, which x5t#s256 already covers")
            }
            Self::UnencodedPayloadWithPeriod => {
                f.write_str("an unencoded payload with a period cannot be in a compact jws")
            }
            Self::UnencodedPayloadNotUtf8 => {
                f.write_str("an unencoded payload carried in a jws must be utf-8")
            }
            Self::ContentTypeWithSigD => f.write_str("cty cannot be written with a sigd"),
            Self::ContentTimeStampWithSigD => f.write_str("adotst cannot be written with a sigd"),
            Self::SigDWithoutReferences => f.write_str("a sigd must name at least one document"),
            Self::NonStringPayload => f.write_str("jws payload is not a string"),
            Self::DefectiveSignature { signature, defect } => {
                write!(f, "signature {signature} of the jws is defective: {defect}")
            }
            Self::HttpHeadersSigD { signature } => {
                write!(
                    f,
                    "signature {signature} of the jws has an httpheaders sigd"
                )
            }
            Self::UnreadableSigD => f.write_str("the sigd of the jws is not one rades reads"),
            Self::DetachedContentCount { expected, actual } => write!(
                f,
                "the jws signs {expected} detached documents, {actual} were given"
            ),
            Self::SigDHashMismatch { index } => {
                write!(f, "document {index} does not match its hash in sigd")
            }
            Self::UnencodedPayloadMismatch => {
                f.write_str("the jws payload is base64url-encoded, not unencoded")
            }
            Self::CanonicalizationWithComments => {
                f.write_str("a canonicalization with comments is never created")
            }
            Self::InheritedXmlAttribute { attribute } => write!(
                f,
                "an ancestor of what is signed carries {attribute}, which the canonicalization inherits"
            ),
            Self::AlreadySigned => f.write_str("the document already holds a signature"),
            Self::NotFacturae => {
                f.write_str("the root is not a facturae 3.2, 3.2.1 or 3.2.2 invoice")
            }
            Self::FacturaeVersionRefused { version } => {
                write!(f, "facturae {version} invoices are no longer accepted")
            }
            Self::FacturaeAlgorithm { algorithm } => {
                write!(f, "the facturae recipe does not sign with {algorithm}")
            }
            Self::NoEnvelopedSignature => {
                f.write_str("the document holds no enveloped signature to co-sign")
            }
            Self::IdentifierMissing(id) => write!(f, "no element has identifier {id:?}"),
            Self::IdentifierRepeated(id) => {
                write!(f, "several elements have identifier {id:?}")
            }
            Self::SignatureInsideSigned => f.write_str("the signature would be in what it signs"),
            Self::EmptyInsertionPoint(id) => write!(f, "{id:?} is empty, not the root"),
            Self::InsertionPointNotSupported => f.write_str("no insertion point in this packaging"),
            Self::NoInternallyDetachedSignature => {
                f.write_str("no signature references that element")
            }
            Self::TargetInsideSignature => f.write_str("the element is in a signature"),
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
            Self::SeveralCommitmentTypes => {
                f.write_str("cades and pades allow one commitment type per signer")
            }
            Self::CommitmentTypeWithoutUri => {
                f.write_str("commitment type has no uri, which an xades signature needs")
            }
            Self::CommitmentQualifierInXades => {
                f.write_str("commitment qualifiers are not supported in xades")
            }
            Self::CommitmentObjectOutOfRange { position, objects } => write!(
                f,
                "commitment names signed data object {position}, the signature has {objects}"
            ),
            Self::CommitmentObjectRepeated { position } => {
                write!(f, "commitment names signed data object {position} twice")
            }
            Self::AgePackaging => {
                f.write_str("the age 1.9 recipe signs enveloped or internally detached only")
            }
            Self::AgePostalAddress => f.write_str("the age 1.9 recipe writes no postal address"),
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
            Self::NoObjectsToTimeStamp => {
                f.write_str("individual time stamp names no signed data object")
            }
            Self::TimeStampObjectOutOfRange { position, objects } => write!(
                f,
                "time stamp names signed data object {position}, the signature has {objects}"
            ),
            Self::TimeStampObjectRepeated { position } => {
                write!(f, "time stamp names signed data object {position} twice")
            }
            Self::ArchiveTimeStamp => f.write_str("signature has an archive time stamp"),
            Self::MalformedSignature(reason) => write!(f, "malformed signature: {reason}"),
            Self::RejectedDigestAlgorithm(name) => write!(f, "rejected digest algorithm {name}"),
            Self::Ocsp(error) => error.fmt(f),
            Self::TimeStamp(error) => error.fmt(f),
            Self::Pdf(error) => error.fmt(f),
            Self::Xml(error) => error.fmt(f),
            Self::Zip(error) => error.fmt(f),
            Self::Asic(error) => error.fmt(f),
            Self::Encoding(reason) => write!(f, "der encoding failed: {reason}"),
        }
    }
}
