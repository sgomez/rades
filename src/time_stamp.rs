//! RFC 3161 time stamps without network access: the request to send and the check of its response.

mod error;
mod read;

pub use error::TimeStampError;

use std::time::Duration;

use der::asn1::{Int, OctetString, Uint};
use der::{Encode, Sequence};
use rand_core::CryptoRng;
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::spki::AlgorithmIdentifierOwned;

use crate::ber::{self, Element};
use crate::cades::{self, Defect, Signer, SigningCertificate};
use crate::cms::{self, ID_SIGNED_DATA};
use crate::{Certificate, DigestAlgorithm, Error, ObjectIdentifier};

const NONCE_LEN: usize = 8;
/// The `granted` and `grantedWithMods` statuses.
const GRANTED: [u32; 2] = [0, 1];
const ID_TST_INFO: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.1.4");

/// A time-stamp request, to send to a TSA as `application/timestamp-query`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimeStampRequest {
    algorithm: DigestAlgorithm,
    digest: Vec<u8>,
    policy: Option<ObjectIdentifier>,
    nonce: Int,
    der: Vec<u8>,
}

impl TimeStampRequest {
    /// Asks to stamp `digest`, under `policy` if given, with the TSA certificate in the token.
    ///
    /// # Errors
    /// [`Error::LegacyDigestAlgorithm`] for SHA-1, and [`Error::DigestLength`] if `digest` is not
    /// as long as the output of `algorithm`.
    pub fn new(
        algorithm: DigestAlgorithm,
        digest: &[u8],
        policy: Option<ObjectIdentifier>,
        rng: &mut impl CryptoRng,
    ) -> Result<Self, Error> {
        algorithm.check_creation(&[])?;
        algorithm.check_length(digest)?;
        let mut nonce = [0; NONCE_LEN];
        rng.fill_bytes(&mut nonce);
        let nonce = Int::from(Uint::new(&nonce)?);
        let der = TimeStampReq {
            version: 1,
            message_imprint: MessageImprint {
                hash_algorithm: algorithm.identifier(),
                hashed_message: OctetString::new(digest)?,
            },
            req_policy: policy,
            nonce: nonce.clone(),
            cert_req: true,
        }
        .to_der()?;
        Ok(Self {
            algorithm,
            digest: digest.to_vec(),
            policy,
            nonce,
            der,
        })
    }

    /// The DER `TimeStampReq`.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.der
    }

    /// Checks `response`, a `TimeStampResp` in BER or DER, against this request.
    ///
    /// It does not say that the time stamp is valid: neither the token's signature nor the TSA's
    /// certificate chain is verified.
    ///
    /// The signing-certificate attribute is compared by its hash if rades signs with the algorithm,
    /// and by its issuer and serial number if present. SHA-1 is not, so a
    /// `signing-certificate` attribute (v1) without them is an error.
    ///
    /// # Errors
    /// - [`TimeStampError::Refused`] if the TSA granted no token.
    /// - [`TimeStampError::Malformed`] if the response or its token cannot be read.
    /// - [`Error::RejectedDigestAlgorithm`] if the token uses MD5 anywhere.
    /// - [`TimeStampError::NotToken`] if the token is not a `SignedData` over a `TSTInfo`, and
    ///   [`TimeStampError::SignerCount`] if it does not have one signer.
    /// - [`TimeStampError::DigestAlgorithmMismatch`], [`TimeStampError::ImprintMismatch`],
    ///   [`TimeStampError::NonceMismatch`] or [`TimeStampError::PolicyMismatch`] if it does not
    ///   answer this request.
    /// - [`TimeStampError::MissingCertificate`], [`TimeStampError::MissingSigningCertificate`],
    ///   [`TimeStampError::SigningCertificateMismatch`] or
    ///   [`TimeStampError::UnsupportedCertificateHash`] if it does not identify the certificate it
    ///   embeds.
    pub fn check(&self, response: &[u8]) -> Result<TimeStampToken, Error> {
        let response = read::Response::from_ber(response).map_err(|e| malformed(&e))?;
        let status = response.status;
        if !GRANTED.contains(&status.code) {
            return Err(TimeStampError::Refused {
                status: status.code,
                reason: status.reason,
            }
            .into());
        }
        let received = response
            .token
            .ok_or_else(|| malformed(&ber::Error::MissingElement))?;
        let Read {
            token,
            nonce,
            mut algorithms,
        } = TimeStampToken::read(received)?;
        algorithms.push(token.imprint.algorithm);
        cades::reject_md5(&algorithms)?;
        check_signing_certificate(&token.signer, received)?;
        if token.imprint.algorithm != self.algorithm.oid() {
            return Err(TimeStampError::DigestAlgorithmMismatch {
                expected: self.algorithm,
                actual: token.imprint.algorithm.to_string(),
            }
            .into());
        }
        if token.imprint.digest != self.digest {
            return Err(TimeStampError::ImprintMismatch.into());
        }
        if nonce.as_ref() != Some(&self.nonce) {
            return Err(TimeStampError::NonceMismatch.into());
        }
        if let Some(policy) = self.policy.filter(|policy| *policy != token.policy) {
            return Err(TimeStampError::PolicyMismatch {
                expected: policy.to_string(),
                actual: token.policy.to_string(),
            }
            .into());
        }
        Ok(token)
    }
}

/// The token of a time stamp, as the TSA returned it, and what it states.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimeStampToken {
    bytes: Vec<u8>,
    time: Duration,
    accuracy: Duration,
    ordering: bool,
    policy: ObjectIdentifier,
    serial_number: Vec<u8>,
    imprint: Imprint,
    /// The contents of `TSTInfo.tsa`, a `GeneralName` in BER.
    tsa: Option<Vec<u8>>,
    /// The `TSTInfo` as the TSA signed it.
    info: Vec<u8>,
    signer: Box<Signer>,
    defects: Vec<Defect>,
}

/// A token with what only the check of a response needs.
struct Read {
    token: TimeStampToken,
    nonce: Option<Int>,
    /// Every algorithm its CMS names.
    algorithms: Vec<ObjectIdentifier>,
}

impl TimeStampToken {
    fn read(element: Element<'_>) -> Result<Read, Error> {
        let content_info =
            cms::read::ContentInfo::from_ber(element.raw()).map_err(|e| malformed(&e))?;
        check_content_type(content_info.content_type, ID_SIGNED_DATA)?;
        let (decoded, algorithms) =
            cades::decode_without_time_stamps(element.raw()).map_err(|error| match error {
                Error::MalformedSignature(reason) => TimeStampError::Malformed(reason).into(),
                error => error,
            })?;
        check_content_type(decoded.content_type(), ID_TST_INFO)?;
        let [signer] = decoded.signers() else {
            return Err(TimeStampError::SignerCount {
                actual: decoded.signers().len(),
            }
            .into());
        };
        let content = decoded
            .content()
            .ok_or_else(|| malformed(&ber::Error::MissingElement))?;
        let info = read::TstInfo::from_ber(content).map_err(|e| malformed(&e))?;
        let token = Self {
            bytes: element.raw().to_vec(),
            time: info.time,
            accuracy: info.accuracy,
            ordering: info.ordering,
            policy: info.policy,
            serial_number: info.serial_number.as_bytes().to_vec(),
            imprint: Imprint {
                algorithm: info.message_imprint.hash_algorithm.oid,
                digest: info.message_imprint.hashed_message.into_bytes().into_vec(),
            },
            tsa: info.tsa,
            info: content.to_vec(),
            signer: Box::new(signer.clone()),
            defects: decoded.defects().to_vec(),
        };
        Ok(Read {
            token,
            nonce: info.nonce,
            algorithms,
        })
    }

    /// Reads a token found in a signature, which no request says anything about; it may lack
    /// what [`TimeStampRequest::check`] asks of the certificate.
    pub(crate) fn read_attribute(bytes: &[u8]) -> Result<Self, Error> {
        Self::read_first(bytes, <[u8]>::is_empty)
    }

    /// The same of a token followed by the zeros that pad a PDF's `/Contents`.
    pub(crate) fn read_padded(contents: &[u8]) -> Result<Self, Error> {
        Self::read_first(contents, |trailing| trailing.iter().all(|byte| *byte == 0))
    }

    /// Reads the first element of `input`; what follows it is a defect unless `tolerated`.
    fn read_first(input: &[u8], tolerated: fn(&[u8]) -> bool) -> Result<Self, Error> {
        let element = Element::first(input).map_err(|e| malformed(&e))?;
        let mut token = Self::read(element)?.token;
        if !tolerated(&input[element.raw().len()..]) {
            token.defects.push(Defect::TrailingBytes);
        }
        Ok(token)
    }

    /// The `ContentInfo` byte for byte as the TSA returned it.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// What was tolerated to read the token.
    #[must_use]
    pub fn defects(&self) -> &[Defect] {
        &self.defects
    }

    /// Whether the token is over `data`, in whichever digest it names that rades computes.
    pub(crate) fn is_over(&self, data: &[u8]) -> bool {
        DigestAlgorithm::ALL
            .into_iter()
            .find(|algorithm| algorithm.oid() == self.imprint.algorithm)
            .is_some_and(|algorithm| algorithm.digest(data) == self.imprint.digest)
    }

    /// The directory name the TSA gives itself (`TSTInfo.tsa`), as an RFC 4514 string.
    #[must_use]
    pub fn tsa_name(&self) -> Option<String> {
        match self.tsa()? {
            Ok(GeneralName::DirectoryName(name)) => Some(name.to_string()),
            _ => None,
        }
    }

    /// The name the TSA gives itself, which may not be readable.
    pub(crate) fn tsa(&self) -> Option<ber::Result<GeneralName>> {
        let name = Element::from_ber(self.tsa.as_deref()?);
        Some(name.and_then(Element::decode))
    }

    /// The `TSTInfo` as the TSA signed it.
    pub(crate) fn info(&self) -> &[u8] {
        &self.info
    }

    pub(crate) fn signer(&self) -> &Signer {
        &self.signer
    }

    /// The `ContentInfo` in DER, with every value the TSA signed unchanged.
    pub(crate) fn to_der(&self) -> Result<Vec<u8>, Error> {
        Element::from_ber(&self.bytes)
            .and_then(Element::to_der)
            .map_err(|e| Error::Encoding(e.to_string()))
    }

    /// When the TSA stamped, as the time since the Unix epoch.
    #[must_use]
    pub fn time(&self) -> Duration {
        self.time
    }

    pub(crate) fn accuracy(&self) -> Duration {
        self.accuracy
    }

    pub(crate) fn ordering(&self) -> bool {
        self.ordering
    }

    /// The policy the TSA stamped under.
    #[must_use]
    pub fn policy(&self) -> ObjectIdentifier {
        self.policy
    }

    /// The serial number the TSA gave the token, big-endian.
    #[must_use]
    pub fn serial_number(&self) -> &[u8] {
        &self.serial_number
    }

    /// What the token stamps.
    #[must_use]
    pub fn imprint(&self) -> &Imprint {
        &self.imprint
    }

    /// The certificate the TSA says it signed with, unverified; `None` if the token does not
    /// embed it, which [`TimeStampRequest::check`] rejects.
    #[must_use]
    pub fn certificate(&self) -> Option<&Certificate> {
        self.signer.certificate()
    }
}

/// The digest a time stamp covers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Imprint {
    algorithm: ObjectIdentifier,
    digest: Vec<u8>,
}

impl Imprint {
    /// The digest algorithm's object identifier.
    #[must_use]
    pub fn algorithm(&self) -> ObjectIdentifier {
        self.algorithm
    }

    /// The digest of the stamped data.
    #[must_use]
    pub fn digest(&self) -> &[u8] {
        &self.digest
    }

    /// Whether it is the digest of `data`; false if rades does not compute the algorithm.
    pub(crate) fn covers(&self, data: &[u8]) -> bool {
        DigestAlgorithm::ALL
            .into_iter()
            .find(|algorithm| algorithm.oid() == self.algorithm)
            .is_some_and(|algorithm| algorithm.digest(data) == self.digest)
    }
}

fn check_content_type(
    actual: ObjectIdentifier,
    expected: ObjectIdentifier,
) -> Result<(), TimeStampError> {
    if actual == expected {
        Ok(())
    } else {
        Err(TimeStampError::NotToken {
            content_type: actual.to_string(),
        })
    }
}

/// Checks that the token embeds its signer's certificate and that the signing-certificate
/// attribute names it.
fn check_signing_certificate(signer: &Signer, token: Element<'_>) -> Result<(), TimeStampError> {
    let certificate = signer
        .certificate()
        .ok_or(TimeStampError::MissingCertificate)?;
    let certificates = cms::read::ContentInfo::from_ber(token.raw())
        .and_then(|info| cms::read::SignedData::from_element(info.content))
        .map_err(|e| malformed(&e))?
        .certificates;
    // Encoding it again could change the bytes the attribute hashes.
    let der = certificates
        .iter()
        .map(Element::raw)
        .find(|der| Certificate::from_der(der).is_ok_and(|c| c == *certificate))
        .ok_or(TimeStampError::MissingCertificate)?;
    let Some(SigningCertificate::V1(ids) | SigningCertificate::V2(ids)) =
        signer.signing_certificate()
    else {
        return Err(TimeStampError::MissingSigningCertificate);
    };
    let id = ids
        .first()
        .ok_or(TimeStampError::SigningCertificateMismatch)?;
    let hash_algorithm = id.hash_algorithm().oid();
    let same_hash = DigestAlgorithm::ALL
        .into_iter()
        .find(|algorithm| algorithm.oid() == hash_algorithm)
        .map(|algorithm| algorithm.digest(der) == id.hash());
    let same_issuer_and_serial = id.issuer_serial().map(|id| {
        let tbs = certificate.inner().tbs_certificate();
        id.issuer() == tbs.issuer().to_string()
            && id.serial_number() == tbs.serial_number().as_bytes()
    });
    match (same_hash, same_issuer_and_serial) {
        (Some(false), _) | (_, Some(false)) => Err(TimeStampError::SigningCertificateMismatch),
        (None, None) => Err(TimeStampError::UnsupportedCertificateHash {
            algorithm: hash_algorithm.to_string(),
        }),
        _ => Ok(()),
    }
}

fn malformed(error: &ber::Error) -> TimeStampError {
    TimeStampError::Malformed(error.to_string())
}

#[derive(Sequence)]
struct TimeStampReq {
    version: u8,
    message_imprint: MessageImprint,
    #[asn1(optional = "true")]
    req_policy: Option<ObjectIdentifier>,
    nonce: Int,
    cert_req: bool,
}

#[derive(Sequence)]
struct MessageImprint {
    hash_algorithm: AlgorithmIdentifierOwned,
    hashed_message: OctetString,
}
