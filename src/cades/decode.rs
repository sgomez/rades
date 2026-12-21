//! Decoding a CMS `SignedData` (RFC 5652) into its content and signers, without verifying it.

mod signing_certificate;

pub use signing_certificate::{CertId, IssuerAndSerial, SigningCertificate};

use der::asn1::{ObjectIdentifier, OctetString};
use der::{Decode, Encode, Tag};
use x509_cert::spki::AlgorithmIdentifierOwned;
use x509_cert::time::Time;

use crate::ber::{self, Element};
use crate::cms::read::{self, ID_COUNTERSIGNATURE};
use crate::cms::{
    ID_COMMITMENT_TYPE_INDICATION, ID_CONTENT_TIME_STAMP, ID_MESSAGE_DIGEST,
    ID_SIGNATURE_TIME_STAMP, ID_SIGNED_DATA, ID_SIGNING_TIME, IssuerAndSerialNumber,
};
use crate::signature_policy::{ID_SIGNATURE_POLICY, ID_SIGNATURE_POLICY_STORE};
use crate::signer_attributes::{ID_SIGNER_ATTRIBUTES_V2, ID_SIGNER_LOCATION};
use crate::time_stamp::TimeStampToken;
use crate::{
    Certificate, CommitmentTypeIndication, Error, SignaturePolicy, SignaturePolicyStore,
    SignerAttributesV2, SignerLocation, SigningTime,
};

/// `md5` and `md5WithRSAEncryption`.
const MD5: [ObjectIdentifier; 2] = [
    ObjectIdentifier::new_unwrap("1.2.840.113549.2.5"),
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.4"),
];
/// The tag of the `certificate` choice of `CertificateChoices`, a `SEQUENCE`.
const X509_CERTIFICATE: u8 = 0x30;
const SUBJECT_KEY_IDENTIFIER: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.14");

/// A decoded CMS signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedSignature {
    content_type: ObjectIdentifier,
    content: Option<Vec<u8>>,
    signers: Vec<Signer>,
}

impl DecodedSignature {
    /// The type of the signed content, `id-data` for plain bytes.
    #[must_use]
    pub fn content_type(&self) -> ObjectIdentifier {
        self.content_type
    }

    /// The signed content when attached, `None` when detached.
    #[must_use]
    pub fn content(&self) -> Option<&[u8]> {
        self.content.as_deref()
    }

    /// The signers of the `SignedData`, in encoding order: the roots of the signer tree.
    #[must_use]
    pub fn signers(&self) -> &[Signer] {
        &self.signers
    }
}

/// One `SignerInfo` of a decoded signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signer {
    identifier: SignerIdentifier,
    certificate: Option<Certificate>,
    digest_algorithm: AlgorithmIdentifier,
    signature_algorithm: AlgorithmIdentifier,
    signature_value: Vec<u8>,
    signed_attributes: Vec<Attribute>,
    /// The `SET OF` its signature value covers, `None` when it covers the content.
    pub(super) signed_attributes_der: Option<Vec<u8>>,
    unsigned_attributes: Vec<Attribute>,
    message_digest: Option<Vec<u8>>,
    signing_time: Option<SigningTime>,
    signing_certificate: Option<SigningCertificate>,
    signature_policy: Option<SignaturePolicy>,
    commitment_types: Vec<CommitmentTypeIndication>,
    policy_store: Option<SignaturePolicyStore>,
    signature_time_stamps: Vec<TimeStampToken>,
    location: Option<SignerLocation>,
    attributes: Option<SignerAttributesV2>,
    content_time_stamps: Vec<TimeStampToken>,
    countersignatures: Vec<Signer>,
}

impl Signer {
    /// How the signer names its certificate.
    #[must_use]
    pub fn identifier(&self) -> &SignerIdentifier {
        &self.identifier
    }

    /// The signer's certificate, when the signature embeds it.
    #[must_use]
    pub fn certificate(&self) -> Option<&Certificate> {
        self.certificate.as_ref()
    }

    /// The algorithm that digests the content and the signed attributes.
    #[must_use]
    pub fn digest_algorithm(&self) -> &AlgorithmIdentifier {
        &self.digest_algorithm
    }

    /// The algorithm of the signature value.
    #[must_use]
    pub fn signature_algorithm(&self) -> &AlgorithmIdentifier {
        &self.signature_algorithm
    }

    /// The signature value, unverified.
    #[must_use]
    pub fn signature_value(&self) -> &[u8] {
        &self.signature_value
    }

    /// The signed attributes, in encoding order; empty when the signer signs the content.
    #[must_use]
    pub fn signed_attributes(&self) -> &[Attribute] {
        &self.signed_attributes
    }

    /// The signed attribute of type `oid`, if any.
    #[must_use]
    pub fn signed_attribute(&self, oid: ObjectIdentifier) -> Option<&Attribute> {
        self.signed_attributes.iter().find(|a| a.oid == oid)
    }

    /// The unsigned attributes, in encoding order.
    #[must_use]
    pub fn unsigned_attributes(&self) -> &[Attribute] {
        &self.unsigned_attributes
    }

    /// The `message-digest` signed attribute: the digest of the content.
    #[must_use]
    pub fn message_digest(&self) -> Option<&[u8]> {
        self.message_digest.as_deref()
    }

    /// The `signing-time` signed attribute.
    #[must_use]
    pub fn signing_time(&self) -> Option<SigningTime> {
        self.signing_time
    }

    /// The `signature-policy-identifier` signed attribute.
    #[must_use]
    pub fn signature_policy(&self) -> Option<&SignaturePolicy> {
        self.signature_policy.as_ref()
    }

    /// The `signature-policy-store` unsigned attribute, not compared with the policy hash.
    #[must_use]
    pub fn signature_policy_store(&self) -> Option<&SignaturePolicyStore> {
        self.policy_store.as_ref()
    }

    /// The `signature-time-stamp` unsigned attributes, in encoding order, not compared with the
    /// signature value.
    #[must_use]
    pub fn signature_time_stamps(&self) -> &[TimeStampToken] {
        &self.signature_time_stamps
    }

    /// The values of the `commitment-type-indication` signed attribute, in encoding order.
    #[must_use]
    pub fn commitment_types(&self) -> &[CommitmentTypeIndication] {
        &self.commitment_types
    }

    /// The `signer-location` signed attribute.
    #[must_use]
    pub fn signer_location(&self) -> Option<&SignerLocation> {
        self.location.as_ref()
    }

    /// The `signer-attributes-v2` signed attribute.
    #[must_use]
    pub fn signer_attributes(&self) -> Option<&SignerAttributesV2> {
        self.attributes.as_ref()
    }

    /// The `content-time-stamp` signed attributes, in encoding order, unverified.
    #[must_use]
    pub fn content_time_stamps(&self) -> &[TimeStampToken] {
        &self.content_time_stamps
    }

    /// The `signing-certificate-v2` signed attribute, or else the `signing-certificate`.
    #[must_use]
    pub fn signing_certificate(&self) -> Option<&SigningCertificate> {
        self.signing_certificate.as_ref()
    }

    /// The signers of its signature value, in encoding order across every `countersignature`
    /// unsigned attribute, each with its own countersignatures.
    #[must_use]
    pub fn countersignatures(&self) -> &[Signer] {
        &self.countersignatures
    }
}

/// The certificate a signer names (RFC 5652, section 5.3).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SignerIdentifier {
    /// The issuer, as an RFC 4514 string, and the serial number's bytes.
    IssuerAndSerialNumber {
        /// Issuer distinguished name.
        issuer: String,
        /// Serial number, big-endian.
        serial_number: Vec<u8>,
    },
    /// The certificate's subject key identifier.
    SubjectKeyIdentifier(Vec<u8>),
}

/// An algorithm as the signature encodes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlgorithmIdentifier {
    oid: ObjectIdentifier,
    parameters: Option<Vec<u8>>,
}

impl AlgorithmIdentifier {
    /// The algorithm's object identifier.
    #[must_use]
    pub fn oid(&self) -> ObjectIdentifier {
        self.oid
    }

    /// The DER parameters, `None` when absent.
    #[must_use]
    pub fn parameters(&self) -> Option<&[u8]> {
        self.parameters.as_deref()
    }
}

/// A signed or unsigned attribute: its type and its values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attribute {
    oid: ObjectIdentifier,
    values: Vec<Vec<u8>>,
}

impl Attribute {
    /// The attribute type.
    #[must_use]
    pub fn oid(&self) -> ObjectIdentifier {
        self.oid
    }

    /// Each value: in DER if the attribute is signed, as received if it is unsigned.
    #[must_use]
    pub fn values(&self) -> &[Vec<u8>] {
        &self.values
    }
}

/// Decodes a CMS signature, `.p7s` or `.p7m`, in BER or DER.
///
/// Certificates must be in DER, and excessive nesting is an error.
///
/// # Errors
/// [`Error::MalformedSignature`] if the bytes are not a CMS `SignedData`,
/// [`Error::TimeStamp`] if a content or signature time stamp is not a time-stamp token.
pub fn decode(ber: &[u8]) -> Result<DecodedSignature, Error> {
    decode_with_algorithms(ber).map(|(decoded, _)| decoded)
}

/// [`decode`] for adding to the signature, which EN 319 122-1 section 6.2.1 forbids MD5 in.
pub(super) fn decode_to_extend(ber: &[u8]) -> Result<DecodedSignature, Error> {
    let (decoded, algorithms) = decode_with_algorithms(ber)?;
    reject_md5(&algorithms)?;
    Ok(decoded)
}

fn decode_with_algorithms(ber: &[u8]) -> Result<(DecodedSignature, Vec<ObjectIdentifier>), Error> {
    let (mut decoded, algorithms) = decode_without_time_stamps(ber)?;
    read_time_stamps(&mut decoded.signers)?;
    Ok((decoded, algorithms))
}

pub(crate) fn reject_md5(algorithms: &[ObjectIdentifier]) -> Result<(), Error> {
    if algorithms.iter().any(|oid| MD5.contains(oid)) {
        return Err(Error::RejectedDigestAlgorithm("MD5".to_owned()));
    }
    Ok(())
}

fn read_time_stamps(signers: &mut [Signer]) -> Result<(), Error> {
    for signer in signers {
        signer.content_time_stamps = content_time_stamps(signer)?;
        signer.signature_time_stamps = signature_time_stamps(signer)?;
        read_time_stamps(&mut signer.countersignatures)?;
    }
    Ok(())
}

/// The signature and every algorithm it names. The time stamps of a token are not read, so reading
/// one never reads another inside it.
pub(crate) fn decode_without_time_stamps(
    ber: &[u8],
) -> Result<(DecodedSignature, Vec<ObjectIdentifier>), Error> {
    let content_info = read::ContentInfo::from_ber(ber).map_err(|e| malformed(&e))?;
    if content_info.content_type != ID_SIGNED_DATA {
        return Err(Error::MalformedSignature(format!(
            "content type {} is not signed data",
            content_info.content_type
        )));
    }
    let mut algorithms = Vec::new();
    let decoded = signed_data(content_info.content, &mut algorithms).map_err(|e| malformed(&e))?;
    Ok((decoded, algorithms))
}

pub(super) fn malformed(error: &ber::Error) -> Error {
    Error::MalformedSignature(error.to_string())
}

/// Decodes the `SignedData`, collecting into `algorithms` every algorithm it names.
fn signed_data(
    content: Element<'_>,
    algorithms: &mut Vec<ObjectIdentifier>,
) -> ber::Result<DecodedSignature> {
    let signed_data = read::SignedData::from_element(content)?;
    algorithms.extend(signed_data.digest_algorithms.iter().map(|a| a.oid));
    let certificates = certificates(&signed_data.certificates)?;
    let signers = signed_data
        .signer_infos
        .into_iter()
        .map(|info| signer(info, &certificates, algorithms))
        .collect::<ber::Result<_>>()?;
    Ok(DecodedSignature {
        content_type: signed_data.content_type,
        content: signed_data.content,
        signers,
    })
}

/// The X.509 certificates, read from the bytes received: their signature covers them.
fn certificates(choices: &[Element<'_>]) -> ber::Result<Vec<x509_cert::Certificate>> {
    choices
        .iter()
        .filter(|choice| choice.tag() == X509_CERTIFICATE)
        .map(|choice| Ok(x509_cert::Certificate::from_der(choice.raw())?))
        .collect()
}

fn content_time_stamps(signer: &Signer) -> Result<Vec<TimeStampToken>, Error> {
    signer
        .signed_attributes
        .iter()
        .filter(|a| a.oid == ID_CONTENT_TIME_STAMP)
        .map(|attribute| match attribute.values() {
            [value] => TimeStampToken::read_attribute(value),
            _ => Err(Error::MalformedSignature(
                "content-time-stamp does not have exactly one value".to_owned(),
            )),
        })
        .collect()
}

fn signature_time_stamps(signer: &Signer) -> Result<Vec<TimeStampToken>, Error> {
    signer
        .unsigned_attributes
        .iter()
        .filter(|a| a.oid == ID_SIGNATURE_TIME_STAMP)
        .map(|attribute| match attribute.values() {
            [value] => {
                let element = Element::from_ber(value).map_err(|e| malformed(&e))?;
                // Some programs wrap the token in an `OCTET STRING`.
                match element.octets() {
                    Ok(token) => TimeStampToken::read_attribute(&token),
                    Err(_) => TimeStampToken::read_attribute(value),
                }
            }
            _ => Err(Error::MalformedSignature(
                "signature-time-stamp does not have exactly one value".to_owned(),
            )),
        })
        .collect()
}

fn signer(
    info: read::SignerInfo<'_>,
    certificates: &[x509_cert::Certificate],
    algorithms: &mut Vec<ObjectIdentifier>,
) -> ber::Result<Signer> {
    let signed_attrs = info.signed_attrs;
    let mut countersignatures = Vec::new();
    for countersignature in info
        .unsigned_attrs
        .iter()
        .filter(|a| a.oid == ID_COUNTERSIGNATURE)
    {
        for value in &countersignature.values {
            let info = read::SignerInfo::from_element(*value)?;
            countersignatures.push(signer(info, certificates, algorithms)?);
        }
    }
    let signing_certificate = signing_certificate::decode(&signed_attrs)?;
    let certificate = identified(&info.sid, signing_certificate.as_ref(), certificates);
    let signer = Signer {
        identifier: match info.sid {
            read::SignerIdentifier::IssuerAndSerialNumber(id) => {
                SignerIdentifier::IssuerAndSerialNumber {
                    issuer: id.issuer.to_string(),
                    serial_number: id.serial_number.as_bytes().to_vec(),
                }
            }
            read::SignerIdentifier::SubjectKeyIdentifier(ski) => {
                SignerIdentifier::SubjectKeyIdentifier(ski.into_bytes().into_vec())
            }
        },
        certificate,
        digest_algorithm: algorithm(info.digest_algorithm)?,
        signature_algorithm: algorithm(info.signature_algorithm)?,
        signature_value: info.signature,
        message_digest: single_value::<OctetString>(&signed_attrs, ID_MESSAGE_DIGEST)?
            .map(|digest| digest.into_bytes().into_vec()),
        signing_time: single_value::<Time>(&signed_attrs, ID_SIGNING_TIME)?
            .map(SigningTime::from_time),
        signing_certificate,
        signature_policy: single_value(&signed_attrs, ID_SIGNATURE_POLICY)?,
        policy_store: policy_store(&info.unsigned_attrs)?,
        commitment_types: commitment_types(&signed_attrs)?,
        location: single_der(&signed_attrs, ID_SIGNER_LOCATION)?
            .map(|der| SignerLocation::from_der(&der))
            .transpose()?,
        attributes: single_der(&signed_attrs, ID_SIGNER_ATTRIBUTES_V2)?
            .map(|der| SignerAttributesV2::from_der(&der))
            .transpose()?,
        content_time_stamps: Vec::new(),
        signature_time_stamps: Vec::new(),
        signed_attributes_der: signed_attributes_der(&signed_attrs)?,
        signed_attributes: signed_attributes(signed_attrs)?,
        unsigned_attributes: unsigned_attributes(&info.unsigned_attrs),
        countersignatures,
    };
    algorithms.extend([signer.digest_algorithm.oid, signer.signature_algorithm.oid]);
    if let Some(SigningCertificate::V1(certs) | SigningCertificate::V2(certs)) =
        &signer.signing_certificate
    {
        algorithms.extend(certs.iter().map(|c| c.hash_algorithm().oid));
    }
    Ok(signer)
}

/// Of the certificates `sid` names, the referenced one, or else the first.
fn identified(
    sid: &read::SignerIdentifier,
    reference: Option<&SigningCertificate>,
    certificates: &[x509_cert::Certificate],
) -> Option<Certificate> {
    let named = || certificates.iter().filter(|c| identifies(sid, c));
    let referenced = reference.and_then(SigningCertificate::first);
    named()
        .find(|c| referenced.is_some_and(|id| id.binds(c) == Some(true)))
        .or_else(|| named().next())
        .cloned()
        .map(Certificate::new)
}

fn identifies(sid: &read::SignerIdentifier, certificate: &x509_cert::Certificate) -> bool {
    let tbs = certificate.tbs_certificate();
    match sid {
        read::SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
            issuer,
            serial_number,
        }) => tbs.issuer() == issuer && tbs.serial_number() == serial_number,
        read::SignerIdentifier::SubjectKeyIdentifier(ski) => tbs
            .extensions()
            .into_iter()
            .flatten()
            .filter(|e| e.extn_id == SUBJECT_KEY_IDENTIFIER)
            .any(|e| OctetString::from_der(e.extn_value.as_bytes()).is_ok_and(|v| v == *ski)),
    }
}

fn commitment_types(
    attributes: &[x509_cert::attr::Attribute],
) -> der::Result<Vec<CommitmentTypeIndication>> {
    attributes
        .iter()
        .filter(|a| a.oid == ID_COMMITMENT_TYPE_INDICATION)
        .flat_map(|attribute| attribute.values.iter())
        .map(|value| CommitmentTypeIndication::from_der(&value.to_der()?))
        .collect()
}

/// The value of the attribute of type `oid`, which must have exactly one.
fn single_value<T: for<'a> Decode<'a, Error = der::Error>>(
    attributes: &[x509_cert::attr::Attribute],
    oid: ObjectIdentifier,
) -> der::Result<Option<T>> {
    single_der(attributes, oid)?
        .map(|der| T::from_der(&der))
        .transpose()
}

fn single_der(
    attributes: &[x509_cert::attr::Attribute],
    oid: ObjectIdentifier,
) -> der::Result<Option<Vec<u8>>> {
    let Some(attribute) = attributes.iter().find(|a| a.oid == oid) else {
        return Ok(None);
    };
    match attribute.values.as_slice() {
        [value] => value.to_der().map(Some),
        _ => Err(Tag::Set.value_error().into()),
    }
}

fn policy_store(
    attributes: &[read::UnsignedAttribute<'_>],
) -> ber::Result<Option<SignaturePolicyStore>> {
    let Some(attribute) = attributes
        .iter()
        .find(|a| a.oid == ID_SIGNATURE_POLICY_STORE)
    else {
        return Ok(None);
    };
    match attribute.values.as_slice() {
        [value] => value.decode().map(Some),
        _ => Err(ber::Error::Der(Tag::Set.value_error().into())),
    }
}

fn signed_attributes_der(
    attributes: &[x509_cert::attr::Attribute],
) -> ber::Result<Option<Vec<u8>>> {
    if attributes.is_empty() {
        return Ok(None);
    }
    let mut encoded = attributes
        .iter()
        .map(Encode::to_der)
        .collect::<der::Result<Vec<_>>>()?;
    encoded.sort_unstable();
    ber::tlv(&[read::SET], &encoded.concat()).map(Some)
}

fn signed_attributes(attributes: Vec<x509_cert::attr::Attribute>) -> der::Result<Vec<Attribute>> {
    attributes
        .into_iter()
        .map(|attribute| {
            Ok(Attribute {
                oid: attribute.oid,
                values: attribute
                    .values
                    .iter()
                    .map(Encode::to_der)
                    .collect::<der::Result<_>>()?,
            })
        })
        .collect()
}

fn unsigned_attributes(attributes: &[read::UnsignedAttribute<'_>]) -> Vec<Attribute> {
    attributes
        .iter()
        .map(|attribute| Attribute {
            oid: attribute.oid,
            values: attribute.values.iter().map(|v| v.raw().to_vec()).collect(),
        })
        .collect()
}

fn algorithm(identifier: AlgorithmIdentifierOwned) -> der::Result<AlgorithmIdentifier> {
    Ok(AlgorithmIdentifier {
        oid: identifier.oid,
        parameters: identifier.parameters.map(|p| p.to_der()).transpose()?,
    })
}
