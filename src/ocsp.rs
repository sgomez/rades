//! OCSP (RFC 6960) without network access: the request to send and the response to it.

mod error;
mod read;
mod response;

pub use error::OcspError;
pub(crate) use response::ResponderId;
pub use response::{OcspEntry, OcspResponse, OcspStatus};

use der::asn1::OctetString;
use der::{Encode, Sequence};
use rand_core::CryptoRng;
use x509_cert::ext::Extension;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::AlgorithmIdentifierOwned;

use crate::ber::{self, Element};
use crate::validation::HashFunction;
use crate::{Certificate, Error, ObjectIdentifier};

const NONCE_LEN: usize = 32;
const ID_NONCE: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.1.2");
const SEQUENCE: u8 = 0x30;

/// An OCSP request about one certificate, to send to a responder as `application/ocsp-request`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OcspRequest {
    certificate: Certificate,
    issuer: Certificate,
    /// The value of the nonce extension.
    nonce: OctetString,
    der: Vec<u8>,
}

impl OcspRequest {
    /// Asks for the status of `certificate`, which `issuer` issued, with a nonce of 32 octets.
    ///
    /// # Errors
    /// [`Error::Encoding`] if the request cannot be encoded.
    pub fn new(
        certificate: &Certificate,
        issuer: &Certificate,
        rng: &mut impl CryptoRng,
    ) -> Result<Self, Error> {
        let mut nonce = [0; NONCE_LEN];
        rng.fill_bytes(&mut nonce);
        let nonce = OctetString::new(OctetString::new(nonce)?.to_der()?)?;
        let der = Request {
            tbs: TbsRequest {
                list: vec![SingleRequest {
                    cert_id: CertId::of(certificate, issuer, HashFunction::Sha1)?,
                }],
                extensions: Some(vec![Extension {
                    extn_id: ID_NONCE,
                    critical: false,
                    extn_value: nonce.clone(),
                }]),
            },
        }
        .to_der()?;
        Ok(Self {
            certificate: certificate.clone(),
            issuer: issuer.clone(),
            nonce,
            der,
        })
    }

    /// The DER `OCSPRequest`.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.der
    }

    /// Checks `response`, an `OCSPResponse`, against this request.
    ///
    /// It does not say that the response is valid: neither its signature nor the responder's
    /// certificate is verified, and the certificate may be revoked.
    ///
    /// # Errors
    /// Those of [`OcspResponse::from_der`], [`OcspError::CertificateMismatch`] if it is not about
    /// the certificate asked for, and [`OcspError::NonceMismatch`].
    pub fn check(&self, response: &[u8]) -> Result<OcspResponse, Error> {
        let response = OcspResponse::from_der(response)?;
        if response.entry(&self.certificate, &self.issuer).is_none() {
            return Err(OcspError::CertificateMismatch.into());
        }
        let nonce = response.extensions().iter().find(|e| e.extn_id == ID_NONCE);
        if nonce.is_some_and(|nonce| nonce.extn_value != self.nonce) {
            return Err(OcspError::NonceMismatch.into());
        }
        Ok(response)
    }
}

/// Which certificate is asked about: hashes of its issuer's name and key, and its serial number.
#[derive(Debug, Clone, PartialEq, Eq, Sequence)]
struct CertId {
    hash_algorithm: AlgorithmIdentifierOwned,
    issuer_name_hash: OctetString,
    issuer_key_hash: OctetString,
    serial_number: SerialNumber,
}

impl CertId {
    fn of(
        certificate: &Certificate,
        issuer: &Certificate,
        hash: HashFunction,
    ) -> Result<Self, Error> {
        let name = issuer_name(certificate).map_err(|e| Error::Encoding(e.to_string()))?;
        let key = issuer.inner().tbs_certificate().subject_public_key_info();
        Ok(Self {
            hash_algorithm: hash.identifier_with_null(),
            issuer_name_hash: OctetString::new(hash.digest(name))?,
            issuer_key_hash: OctetString::new(hash.digest(key.subject_public_key.raw_bytes()))?,
            serial_number: certificate
                .inner()
                .tbs_certificate()
                .serial_number()
                .clone(),
        })
    }

    /// Whether both name the same certificate, however each writes the algorithm's parameters.
    fn names(&self, other: &Self) -> bool {
        self.hash_algorithm.oid == other.hash_algorithm.oid
            && self.issuer_name_hash == other.issuer_name_hash
            && self.issuer_key_hash == other.issuer_key_hash
            && self.serial_number == other.serial_number
    }
}

/// The issuer name of `certificate` as received, which is what the `CertID` hashes.
fn issuer_name(certificate: &Certificate) -> ber::Result<&[u8]> {
    let mut fields = Element::from_ber(certificate.der())?
        .children(SEQUENCE)?
        .read()?
        .children(SEQUENCE)?;
    fields.read_if(0xa0)?;
    fields.read()?;
    fields.read()?;
    Ok(fields.read()?.raw())
}

#[derive(Sequence)]
struct Request {
    tbs: TbsRequest,
}

#[derive(Sequence)]
struct TbsRequest {
    list: Vec<SingleRequest>,
    #[asn1(context_specific = "2", tag_mode = "EXPLICIT", optional = "true")]
    extensions: Option<Vec<Extension>>,
}

#[derive(Sequence)]
struct SingleRequest {
    cert_id: CertId,
}

#[cfg(test)]
mod tests;
