//! CAdES baseline signatures (EN 319 122-1) over CMS `SignedData` (RFC 5652).

mod co_sign;
mod content_time_stamp;
mod countersign;
mod decode;
mod pdf;
mod policy_store;
mod rewrite;
mod signature_time_stamp;

pub use co_sign::co_sign;
pub use countersign::{SignerPath, countersign};
pub use decode::{
    AlgorithmIdentifier, Attribute, CertId, DecodedSignature, IssuerAndSerial, Signer,
    SignerIdentifier, SigningCertificate, decode,
};
pub use policy_store::add_signature_policy_store;
pub use signature_time_stamp::{add_signature_time_stamp, signature_time_stamp_request};

pub(crate) use decode::{MD5, decode_without_time_stamps};
use der::asn1::{Any, ObjectIdentifier, OctetString, SetOfVec};
use der::{Decode, Encode};
pub(crate) use pdf::sign_pdf;
use x509_cert::attr::Attribute as DerAttribute;
use x509_cert::ext::pkix::name::GeneralName;

use self::rewrite::Rewrite;
use crate::certificate::PublicKey;
use crate::cms::{
    self, CmsAlgorithmProtection, EssCertIdV2, ID_CMS_ALGORITHM_PROTECTION,
    ID_COMMITMENT_TYPE_INDICATION, ID_CONTENT_HINTS, ID_CONTENT_IDENTIFIER, ID_CONTENT_REFERENCE,
    ID_CONTENT_TIME_STAMP, ID_CONTENT_TYPE, ID_MESSAGE_DIGEST, ID_MIME_TYPE,
    ID_SIGNING_CERTIFICATE_V2, ID_SIGNING_TIME, IssuerAndSerialNumber, IssuerSerial, SignerInfo,
    SigningCertificateV2,
};
use crate::ecdsa;
use crate::signature_policy::ID_SIGNATURE_POLICY;
use crate::signer_attributes::{ID_SIGNER_ATTRIBUTES_V2, ID_SIGNER_LOCATION};
use crate::time_stamp::TimeStampToken;
use crate::{
    Certificate, CommitmentTypeIndication, DataToSign, DigestAlgorithm, Error, ExplicitPolicy,
    SignatureAlgorithm, SignatureValue, SignerAttributesV2, SignerLocation, SigningTime,
};

/// The content a signature covers.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub enum Content<'a> {
    /// Signed but not embedded: the verifier gets it apart.
    Detached(&'a [u8]),
    /// Signed and embedded in the signature.
    Attached(&'a [u8]),
    /// Signed through a digest the caller computed, as a detached signature.
    Digest {
        /// The algorithm that produced `digest`.
        algorithm: DigestAlgorithm,
        /// The digest of the content.
        digest: &'a [u8],
    },
}

/// Which certificates the `SignedData` carries.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub enum Certificates {
    /// The signer certificate only.
    #[default]
    Signer,
    /// The signer certificate and these, typically its chain.
    Chain(Vec<Certificate>),
    /// No certificate.
    None,
}

/// The `content-hints` attribute: what the signed content is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContentHints {
    description: Option<String>,
    content_type: ObjectIdentifier,
}

impl ContentHints {
    /// A description, if any, and the content type of the signed content.
    #[must_use]
    pub fn new(description: Option<String>, content_type: ObjectIdentifier) -> Self {
        Self {
            description,
            content_type,
        }
    }
}

/// The `content-reference` attribute: a link to another message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContentReference {
    /// Content type of the referenced message.
    pub content_type: ObjectIdentifier,
    /// Its `content-identifier`.
    pub signed_content_identifier: Vec<u8>,
    /// The signature value of its originator.
    pub originator_signature_value: Vec<u8>,
}

/// CAdES options beyond the signature algorithm and time.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct Options {
    mime_type: Option<String>,
    content_hints: Option<ContentHints>,
    content_identifier: Option<Vec<u8>>,
    content_reference: Option<ContentReference>,
    signature_policy: Option<ExplicitPolicy>,
    commitment_type: Option<CommitmentTypeIndication>,
    signer_location: Option<SignerLocation>,
    signer_attributes: Option<SignerAttributesV2>,
    content_time_stamp: Option<TimeStampToken>,
    certificates: Certificates,
}

impl Options {
    /// Adds the `mime-type` signed attribute.
    #[must_use]
    pub fn mime_type(mut self, mime_type: impl Into<String>) -> Self {
        self.mime_type = Some(mime_type.into());
        self
    }

    /// Adds the `content-hints` signed attribute.
    #[must_use]
    pub fn content_hints(mut self, hints: ContentHints) -> Self {
        self.content_hints = Some(hints);
        self
    }

    /// Adds the `content-identifier` signed attribute.
    #[must_use]
    pub fn content_identifier(mut self, identifier: Vec<u8>) -> Self {
        self.content_identifier = Some(identifier);
        self
    }

    /// Adds the `content-reference` signed attribute.
    #[must_use]
    pub fn content_reference(mut self, reference: ContentReference) -> Self {
        self.content_reference = Some(reference);
        self
    }

    /// Adds the `signature-policy-identifier` signed attribute.
    #[must_use]
    pub fn signature_policy(mut self, policy: ExplicitPolicy) -> Self {
        self.signature_policy = Some(policy);
        self
    }

    /// Adds the `commitment-type-indication` signed attribute.
    #[must_use]
    pub fn commitment_type(mut self, indication: CommitmentTypeIndication) -> Self {
        self.commitment_type = Some(indication);
        self
    }

    /// Adds the `signer-location` signed attribute.
    #[must_use]
    pub fn signer_location(mut self, location: SignerLocation) -> Self {
        self.signer_location = Some(location);
        self
    }

    /// Adds the `signer-attributes-v2` signed attribute.
    #[must_use]
    pub fn signer_attributes(mut self, attributes: SignerAttributesV2) -> Self {
        self.signer_attributes = Some(attributes);
        self
    }

    /// Adds the `content-time-stamp` signed attribute, a time stamp of the content taken before
    /// signing. Phase 1 refuses a token whose imprint is not that of the content: with a digest
    /// of another algorithm than the token's, the content itself is needed.
    #[must_use]
    pub fn content_time_stamp(mut self, token: TimeStampToken) -> Self {
        self.content_time_stamp = Some(token);
        self
    }

    /// Chooses the certificates embedded in the `SignedData`.
    #[must_use]
    pub fn certificates(mut self, certificates: Certificates) -> Self {
        self.certificates = certificates;
        self
    }
}

/// What phase 2 expects of the signature value.
#[derive(Debug, Clone, Copy)]
enum ValueShape {
    Rsa { modulus_len: usize },
    Ecdsa { order_len: usize },
}

impl ValueShape {
    fn check(self, value: &SignatureValue) -> Result<(), Error> {
        let actual = value.as_bytes().len();
        match self {
            Self::Rsa { modulus_len } if actual != modulus_len => {
                Err(Error::SignatureValueLength {
                    expected: modulus_len,
                    actual,
                })
            }
            Self::Rsa { .. } => Ok(()),
            Self::Ecdsa { order_len } => ecdsa::check(value.as_bytes(), order_len),
        }
    }
}

/// A `SignerInfo` without its signature value.
#[derive(Debug)]
struct PendingSigner {
    signed_attrs: SetOfVec<DerAttribute>,
    /// The signer it countersigns, `None` if it signs the content.
    countersigned: Option<SignerPath>,
}

/// Phase 1 done: the data to sign, waiting for its signature values.
#[derive(Debug)]
pub struct PendingSignature {
    data_to_sign: Vec<DataToSign>,
    signers: Vec<PendingSigner>,
    certificate: Certificate,
    algorithm: SignatureAlgorithm,
    value_shape: ValueShape,
    signed_data: Rewrite,
}

/// Phase 1: builds a CAdES B-B up to its data to sign.
///
/// # Errors
/// - [`Error::AlgorithmMismatch`] if `algorithm` does not fit the certificate's key.
/// - [`Error::DigestAlgorithmMismatch`] or [`Error::DigestLength`] if a digest given as content
///   does not fit `algorithm`.
/// - [`Error::PolicyHashLength`] if the policy hash does not fit its algorithm, and
///   [`Error::PolicyNoticeTextLength`] if a notice of the policy is too long or empty.
/// - [`Error::EmptySignerLocation`] if the signer location has no field, and
///   [`Error::PostalAddressLines`] if its postal address does not have one to six lines.
/// - [`Error::UnsupportedSignerAttributes`] if the signer attributes, as decoded from a
///   signature, hold certified attributes, signed assertions or claimed attributes other
///   than roles in text.
/// - [`Error::NoClaimedRoles`] if the signer attributes claim no role.
/// - [`Error::EmptyText`] if a role or a text of the signer location is empty.
/// - [`Error::ContentTimeStampMismatch`] if the content time stamp is not over the content.
/// - [`Error::ContentTimeStampNeedsContent`] if it is over another algorithm than the digest given
///   as content.
pub fn sign(
    content: Content<'_>,
    certificate: &Certificate,
    algorithm: SignatureAlgorithm,
    signing_time: SigningTime,
    options: &Options,
) -> Result<PendingSignature, Error> {
    build(
        new_signed_data(content)?,
        content,
        certificate,
        algorithm,
        signing_time,
        &options.certificates,
        Some(options),
    )
}

/// Phase 1 of `AutoFirma`'s bare CMS: a `SignedData` signing only `content-type`,
/// `message-digest` and `signing-time`.
///
/// # Errors
/// [`Error::AlgorithmMismatch`] if `algorithm` does not fit the certificate's key.
pub fn sign_bare(
    content: Content<'_>,
    certificate: &Certificate,
    algorithm: SignatureAlgorithm,
    signing_time: SigningTime,
    certificates: &Certificates,
) -> Result<PendingSignature, Error> {
    build(
        new_signed_data(content)?,
        content,
        certificate,
        algorithm,
        signing_time,
        certificates,
        None,
    )
}

fn new_signed_data(content: Content<'_>) -> Result<Rewrite, Error> {
    Rewrite::new(match content {
        Content::Attached(bytes) => Some(bytes),
        Content::Detached(_) | Content::Digest { .. } => None,
    })
}

/// Phase 1 of a signer added to `signed_data`; `options` is `None` for bare CMS.
fn build(
    signed_data: Rewrite,
    content: Content<'_>,
    certificate: &Certificate,
    algorithm: SignatureAlgorithm,
    signing_time: SigningTime,
    certificates: &Certificates,
    options: Option<&Options>,
) -> Result<PendingSignature, Error> {
    value_shape(certificate, algorithm)?;
    if let Some(token) = options.and_then(|options| options.content_time_stamp.as_ref()) {
        content_time_stamp::check(token, content)?;
    }
    let signed_attrs = signed_attributes(
        content_digest(content, algorithm.digest_algorithm())?,
        Some(signed_data.content_type()),
        certificate,
        algorithm,
        signing_time,
        options,
    )?;
    let signer = PendingSigner {
        signed_attrs,
        countersigned: None,
    };
    pending(
        signed_data,
        vec![signer],
        certificate,
        algorithm,
        certificates,
    )
}

/// The signers waiting for their signature values, with what they add to `signed_data`.
fn pending(
    mut signed_data: Rewrite,
    signers: Vec<PendingSigner>,
    certificate: &Certificate,
    algorithm: SignatureAlgorithm,
    certificates: &Certificates,
) -> Result<PendingSignature, Error> {
    let value_shape = value_shape(certificate, algorithm)?;
    let data_to_sign = signers
        .iter()
        .map(|signer| Ok(DataToSign::new(signer.signed_attrs.to_der()?, algorithm)))
        .collect::<Result<_, Error>>()?;
    signed_data.add_digest_algorithm(algorithm.digest_algorithm())?;
    for certificate in embedded_certificates(certificate, certificates) {
        signed_data.add_certificate(certificate.inner().to_der()?);
    }
    Ok(PendingSignature {
        data_to_sign,
        signers,
        certificate: certificate.clone(),
        algorithm,
        value_shape,
        signed_data,
    })
}

fn value_shape(
    certificate: &Certificate,
    algorithm: SignatureAlgorithm,
) -> Result<ValueShape, Error> {
    match (algorithm, certificate.public_key()?) {
        (
            SignatureAlgorithm::RsaPkcs1v15(_) | SignatureAlgorithm::RsaPss(_),
            PublicKey::Rsa { modulus_len },
        ) => Ok(ValueShape::Rsa { modulus_len }),
        (SignatureAlgorithm::Ecdsa(_), PublicKey::Ec { curve }) => Ok(ValueShape::Ecdsa {
            order_len: curve.order_len(),
        }),
        (SignatureAlgorithm::Ecdsa(_), PublicKey::UnsupportedCurve(curve)) => {
            Err(Error::UnsupportedCurve { curve })
        }
        (_, key) => Err(Error::AlgorithmMismatch {
            algorithm,
            key: key.name(),
        }),
    }
}

fn content_digest(content: Content<'_>, expected: DigestAlgorithm) -> Result<Vec<u8>, Error> {
    match content {
        Content::Detached(bytes) | Content::Attached(bytes) => Ok(expected.digest(bytes)),
        Content::Digest {
            algorithm: given,
            digest,
        } => {
            if given != expected {
                return Err(Error::DigestAlgorithmMismatch { given, expected });
            }
            given.check_length(digest)?;
            Ok(digest.to_vec())
        }
    }
}

/// The signed attributes; a countersignature has no `content_type` (RFC 5652, section 11.4).
fn signed_attributes(
    message_digest: Vec<u8>,
    content_type: Option<ObjectIdentifier>,
    certificate: &Certificate,
    algorithm: SignatureAlgorithm,
    signing_time: SigningTime,
    options: Option<&Options>,
) -> Result<SetOfVec<DerAttribute>, Error> {
    let digest_algorithm = algorithm.digest_algorithm();
    let mut attributes = vec![
        attribute(ID_MESSAGE_DIGEST, &OctetString::new(message_digest)?)?,
        attribute(ID_SIGNING_TIME, &signing_time.to_time())?,
    ];
    if let Some(content_type) = content_type {
        attributes.push(attribute(ID_CONTENT_TYPE, &content_type)?);
    }
    if let Some(options) = options {
        attributes.push(attribute(
            ID_SIGNING_CERTIFICATE_V2,
            &signing_certificate_v2(certificate, digest_algorithm)?,
        )?);
        attributes.push(attribute(
            ID_CMS_ALGORITHM_PROTECTION,
            &CmsAlgorithmProtection {
                digest_algorithm: digest_algorithm.identifier(),
                signature_algorithm: algorithm.identifier()?,
            },
        )?);
        attributes.extend(optional_attributes(options)?);
    }
    Ok(SetOfVec::try_from(attributes)?)
}

fn optional_attributes(options: &Options) -> Result<Vec<DerAttribute>, Error> {
    let mut attributes = Vec::new();
    if let Some(mime_type) = &options.mime_type {
        attributes.push(attribute(ID_MIME_TYPE, mime_type)?);
    }
    if let Some(hints) = &options.content_hints {
        attributes.push(attribute(
            ID_CONTENT_HINTS,
            &cms::ContentHints {
                description: hints.description.clone(),
                content_type: hints.content_type,
            },
        )?);
    }
    if let Some(identifier) = &options.content_identifier {
        attributes.push(attribute(
            ID_CONTENT_IDENTIFIER,
            &OctetString::new(identifier.as_slice())?,
        )?);
    }
    if let Some(reference) = &options.content_reference {
        attributes.push(attribute(
            ID_CONTENT_REFERENCE,
            &cms::ContentReference {
                content_type: reference.content_type,
                signed_content_identifier: OctetString::new(
                    reference.signed_content_identifier.as_slice(),
                )?,
                originator_signature_value: OctetString::new(
                    reference.originator_signature_value.as_slice(),
                )?,
            },
        )?);
    }
    if let Some(policy) = &options.signature_policy {
        attributes.push(DerAttribute {
            oid: ID_SIGNATURE_POLICY,
            values: SetOfVec::try_from(vec![Any::from_der(&policy.to_der()?)?])?,
        });
    }
    if let Some(indication) = &options.commitment_type {
        attributes.push(DerAttribute {
            oid: ID_COMMITMENT_TYPE_INDICATION,
            values: SetOfVec::try_from(vec![Any::from_der(&indication.to_der()?)?])?,
        });
    }
    if let Some(location) = &options.signer_location {
        attributes.push(raw_attribute(ID_SIGNER_LOCATION, &location.to_der()?)?);
    }
    if let Some(signer_attributes) = &options.signer_attributes {
        attributes.push(raw_attribute(
            ID_SIGNER_ATTRIBUTES_V2,
            &signer_attributes.to_der()?,
        )?);
    }
    if let Some(token) = &options.content_time_stamp {
        attributes.push(raw_attribute(ID_CONTENT_TIME_STAMP, &token.to_der()?)?);
    }
    Ok(attributes)
}

fn raw_attribute(oid: ObjectIdentifier, value: &[u8]) -> Result<DerAttribute, Error> {
    Ok(DerAttribute {
        oid,
        values: SetOfVec::try_from(vec![Any::from_der(value)?])?,
    })
}

fn embedded_certificates<'a>(
    signer: &'a Certificate,
    certificates: &'a Certificates,
) -> Vec<&'a Certificate> {
    match certificates {
        Certificates::Signer => vec![signer],
        Certificates::Chain(chain) => [signer].into_iter().chain(chain).collect(),
        Certificates::None => Vec::new(),
    }
}

fn attribute(oid: ObjectIdentifier, value: &impl Encode) -> Result<DerAttribute, Error> {
    Ok(DerAttribute {
        oid,
        values: SetOfVec::try_from(vec![Any::from_der(&value.to_der()?)?])?,
    })
}

fn signing_certificate_v2(
    certificate: &Certificate,
    digest_algorithm: DigestAlgorithm,
) -> Result<SigningCertificateV2, Error> {
    let tbs = certificate.inner().tbs_certificate();
    Ok(SigningCertificateV2 {
        certs: vec![EssCertIdV2 {
            hash_algorithm: (digest_algorithm != DigestAlgorithm::Sha256)
                .then(|| digest_algorithm.identifier()),
            cert_hash: OctetString::new(digest_algorithm.digest(&certificate.inner().to_der()?))?,
            issuer_serial: IssuerSerial {
                issuer: vec![GeneralName::DirectoryName(tbs.issuer().clone())],
                serial_number: tbs.serial_number().clone(),
            },
        }],
    })
}

impl PendingSignature {
    /// The data to sign, one signature value each.
    #[must_use]
    pub fn data_to_sign(&self) -> &[DataToSign] {
        &self.data_to_sign
    }

    /// Phase 2: the encoded CAdES with the signature values, matched by position.
    ///
    /// # Errors
    /// [`Error::SignatureValueCount`] or [`Error::SignatureValueLength`] if a value has the
    /// wrong shape.
    pub fn complete(mut self, values: &[SignatureValue]) -> Result<Vec<u8>, Error> {
        if values.len() != self.signers.len() {
            return Err(Error::SignatureValueCount {
                expected: self.signers.len(),
                actual: values.len(),
            });
        }
        for value in values {
            self.value_shape.check(value)?;
        }
        let tbs = self.certificate.inner().tbs_certificate();
        let mut countersignatures = Vec::new();
        for (signer, value) in self.signers.into_iter().zip(values) {
            let signer_info = SignerInfo {
                version: 1,
                sid: IssuerAndSerialNumber {
                    issuer: tbs.issuer().clone(),
                    serial_number: tbs.serial_number().clone(),
                },
                digest_algorithm: self.algorithm.digest_algorithm().identifier(),
                signed_attrs: signer.signed_attrs,
                signature_algorithm: self.algorithm.identifier()?,
                signature: OctetString::new(value.as_bytes())?,
            };
            match signer.countersigned {
                None => self.signed_data.add_signer_info(&signer_info)?,
                Some(path) => countersignatures.push((path, signer_info)),
            }
        }
        self.signed_data.add_countersignatures(&countersignatures)?;
        self.signed_data.finish()
    }
}
