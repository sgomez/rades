//! A JWS at B-B: the protected header written in phase 1, the signature value in phase 2.

use base64ct::{Base64, Encoding as _};
use der::Encode;
use rand_core::CryptoRng;
use x509_cert::ext::pkix::name::GeneralName;

use super::content::{Content, Payload};
use super::write::{self, array, component, object, short_media_type, strings};
use super::{Options, Serialization, rewrite};
use crate::cades::SignerPath;
use crate::cms::IssuerSerial;
use crate::json::insert::string;
use crate::json::to_base64url;
use crate::signing::{ValueShape, value_shape};
use crate::time_stamp::{TimeStampRequest, TimeStampToken};
use crate::{
    Certificate, DataToSign, DigestAlgorithm, Error, ObjectIdentifier, SignatureAlgorithm,
    SignatureValue, SigningTime, ecdsa,
};

/// A signature without its value.
#[derive(Debug, Clone)]
pub(super) struct Part {
    protected: String,
    header: Option<String>,
    shape: ValueShape,
}

/// How the signature values become a JWS.
#[derive(Debug, Clone)]
pub(super) enum Finish {
    Compact(Vec<u8>),
    Json {
        general: bool,
        payload: Option<String>,
    },
    CoSign(Vec<u8>),
    Countersign {
        jws: Vec<u8>,
        targets: Vec<SignerPath>,
    },
}

/// Phase 1 done: the data to sign, waiting for the signature values.
#[derive(Debug, Clone)]
pub struct PendingSignature {
    parts: Vec<Part>,
    data_to_sign: Vec<DataToSign>,
    finish: Finish,
}

/// Phase 1 of a B-B JWS over `payload`, its certificate in `x5c` and its time in `iat`.
///
/// # Errors
/// - [`Error::AlgorithmMismatch`] or [`Error::UnsupportedCurve`] if `algorithm` does not fit the
///   certificate's key, and [`Error::NoJwsAlgorithm`] if RFC 7518 has no `alg` for it: ECDSA
///   hashes with SHA-256 on P-256, SHA-384 on P-384 and SHA-512 on P-521, and SHA-3 has none.
/// - [`Error::CompactUnprotectedHeader`] for a compact JWS with a policy store.
/// - [`Error::UnencodedPayload`] for an unencoded payload that is not UTF-8 in a JSON
///   serialization, or that holds a `.` in a compact one.
/// - [`Error::ContentTypeOnDetached`], [`Error::NoSignedObjects`],
///   [`Error::MixedSigDMechanisms`] and [`Error::PartialContentTypes`] about the payload.
/// - [`Error::ContentTimeStampMismatch`] if the content time stamp is over other data.
/// - [`Error::UnknownPolicyHash`] or [`Error::PolicyDocumentMismatch`] for a policy store
///   without a policy or with another document.
/// - The errors of the shared types: [`Error::JadesPolicyHash`],
///   [`Error::CommitmentQualifierInJades`], [`Error::JadesPostalAddressLines`], ….
pub fn sign(
    payload: Payload<'_>,
    serialization: Serialization,
    certificate: &Certificate,
    algorithm: SignatureAlgorithm,
    signing_time: SigningTime,
    options: &Options,
) -> Result<PendingSignature, Error> {
    let content = Content::new(payload, !options.unencoded_payload)?;
    let (part, data) = draft(&content, certificate, algorithm, signing_time, options)?;
    let finish = match serialization {
        Serialization::Compact if part.header.is_some() => {
            return Err(Error::CompactUnprotectedHeader);
        }
        Serialization::Compact => Finish::Compact(content.compact_payload()?),
        _ => Finish::Json {
            general: serialization == Serialization::General,
            payload: content.json_payload()?,
        },
    };
    Ok(PendingSignature::new(vec![(part, data)], finish))
}

/// The request to time-stamp what a signature of `payload` with `options` would sign, for
/// [`Options::content_time_stamp`].
///
/// # Errors
/// The errors of [`sign`] about the payload, and [`Error::DigestLength`] if the request cannot be
/// built.
pub fn content_time_stamp_request(
    payload: Payload<'_>,
    options: &Options,
    algorithm: DigestAlgorithm,
    policy: Option<ObjectIdentifier>,
    rng: &mut impl CryptoRng,
) -> Result<TimeStampRequest, Error> {
    let content = Content::new(payload, !options.unencoded_payload)?;
    let data = content.time_stamped();
    TimeStampRequest::new(algorithm, &algorithm.digest(&data), policy, rng)
}

fn alg(algorithm: SignatureAlgorithm, shape: ValueShape) -> Result<&'static str, Error> {
    use DigestAlgorithm::{Sha256, Sha384, Sha512};
    use SignatureAlgorithm::{Ecdsa, RsaPkcs1v15, RsaPss};
    Ok(match (algorithm, shape) {
        (RsaPkcs1v15(Sha256), _) => "RS256",
        (RsaPkcs1v15(Sha384), _) => "RS384",
        (RsaPkcs1v15(Sha512), _) => "RS512",
        (RsaPss(Sha256), _) => "PS256",
        (RsaPss(Sha384), _) => "PS384",
        (RsaPss(Sha512), _) => "PS512",
        (Ecdsa(Sha256), ValueShape::Ecdsa { order_len: 32 }) => "ES256",
        (Ecdsa(Sha384), ValueShape::Ecdsa { order_len: 48 }) => "ES384",
        (Ecdsa(Sha512), ValueShape::Ecdsa { order_len: 66 }) => "ES512",
        (SignatureAlgorithm::Ed25519, _) => "EdDSA",
        _ => return Err(Error::NoJwsAlgorithm(algorithm)),
    })
}

/// `kid` as DSS writes it: the base64 of the DER `IssuerSerial` (RFC 5035).
fn kid(certificate: &Certificate) -> Result<String, Error> {
    let tbs = certificate.inner().tbs_certificate();
    let issuer_serial = IssuerSerial {
        issuer: vec![GeneralName::DirectoryName(tbs.issuer().clone())],
        serial_number: tbs.serial_number().clone(),
    };
    Ok(Base64::encode_string(&issuer_serial.to_der()?))
}

fn check_content_time_stamp(token: &TimeStampToken, data: &[u8]) -> Result<(), Error> {
    let imprint = token.imprint();
    DigestAlgorithm::ALL
        .into_iter()
        .find(|a| a.oid() == imprint.algorithm())
        .filter(|a| a.digest(data) == imprint.digest())
        .map(|_| ())
        .ok_or(Error::ContentTimeStampMismatch)
}

/// The signature of `content`: its protected and unprotected headers, and its data to sign.
pub(super) fn draft(
    content: &Content,
    certificate: &Certificate,
    algorithm: SignatureAlgorithm,
    signing_time: SigningTime,
    options: &Options,
) -> Result<(Part, DataToSign), Error> {
    let shape = value_shape(certificate, algorithm)?;
    let der = certificate.inner().to_der()?;
    let mut members = vec![("alg", string(alg(algorithm, shape)?))];
    if let Some(media_type) = &options.content_type {
        if !content.is_attached() {
            return Err(Error::ContentTypeOnDetached);
        }
        members.push(("cty", string(short_media_type(media_type))));
    }
    if options.key_identifier {
        members.push(("kid", string(&kid(certificate)?)));
    }
    members.push(match options.certificate_digest {
        None => {
            let thumbprint = DigestAlgorithm::Sha256.digest(&der);
            ("x5t#S256", string(&to_base64url(&thumbprint)))
        }
        Some(digest) => ("x5t#o", write::certificate_digest(digest, &der)),
    });
    let mut chain = vec![Base64::encode_string(&der)];
    for certificate in &options.chain {
        chain.push(Base64::encode_string(&certificate.inner().to_der()?));
    }
    members.push(("x5c", strings(chain)));
    let seconds = signing_time.date_time().unix_duration().as_secs();
    members.push(("iat", seconds.to_string()));
    // Ed25519 hashes nothing; `sigD` hashes with SHA-512, as RFC 8032 does inside Ed25519.
    let reference_digest = algorithm
        .digest_algorithm()
        .unwrap_or(DigestAlgorithm::Sha512);
    let signed_data = content.signed_data(reference_digest)?;
    let critical: Vec<&str> = [(!content.b64, "b64"), (signed_data.is_some(), "sigD")]
        .into_iter()
        .filter_map(|(present, name)| present.then_some(name))
        .collect();
    if !critical.is_empty() {
        members.push(("crit", strings(critical)));
    }
    if !content.b64 {
        members.push(("b64", "false".to_owned()));
    }
    if let Some(signed_data) = signed_data {
        members.push(("sigD", signed_data));
    }
    if let Some(policy) = &options.policy {
        members.push(("sigPId", write::policy(policy)?));
    }
    if !options.commitments.is_empty() {
        members.push(("srCms", write::commitments(&options.commitments)?));
    }
    if let Some(location) = &options.location {
        members.push(("sigPl", write::place(location)?));
    }
    if let Some(attributes) = &options.attributes {
        members.push(("srAts", write::attributes(attributes)?));
    }
    if let Some(token) = &options.content_time_stamp {
        check_content_time_stamp(token, &content.time_stamped())?;
        members.push(("adoTst", write::time_stamp(&token.to_der()?)));
    }
    let protected = to_base64url(object(members).as_bytes());
    let header = match &options.policy_store {
        None => None,
        Some(store) => {
            let policy = options
                .policy
                .as_ref()
                .filter(|p| !p.has_zero_hash())
                .ok_or(Error::UnknownPolicyHash)?;
            if !store.fits(policy) {
                return Err(Error::PolicyDocumentMismatch);
            }
            let store = component("sigPSt", &write::policy_store(store), false);
            Some(object([("etsiU", array([store]))]))
        }
    };
    let input = [protected.as_bytes(), b".", &content.signed()].concat();
    let data = DataToSign::new(input, algorithm);
    Ok((
        Part {
            protected,
            header,
            shape,
        },
        data,
    ))
}

impl Part {
    /// The members of its JSON object, with `signature` as written.
    fn members(&self, signature: &str) -> String {
        let header = self
            .header
            .as_ref()
            .map_or_else(String::new, |h| format!(",\"header\":{h}"));
        format!(
            "\"protected\":{}{header},\"signature\":{}",
            string(&self.protected),
            string(signature)
        )
    }
}

impl PendingSignature {
    pub(super) fn new(parts: Vec<(Part, DataToSign)>, finish: Finish) -> Self {
        let (parts, data_to_sign) = parts.into_iter().unzip();
        Self {
            parts,
            data_to_sign,
            finish,
        }
    }

    /// The data to sign, one for each signature value.
    #[must_use]
    pub fn data_to_sign(&self) -> &[DataToSign] {
        &self.data_to_sign
    }

    /// Phase 2: the whole JWS with the signature values, matched to the data to sign by
    /// position, without the payload when it is detached; ECDSA's DER value is written as
    /// `r ‖ s` (RFC 7518, section 3.4).
    ///
    /// # Errors
    /// [`Error::SignatureValueCount`], [`Error::SignatureValueLength`] or
    /// [`Error::InvalidEcdsaSignature`] if the values have the wrong count or shape.
    pub fn complete(self, values: &[SignatureValue]) -> Result<Vec<u8>, Error> {
        if values.len() != self.parts.len() {
            return Err(Error::SignatureValueCount {
                expected: self.parts.len(),
                actual: values.len(),
            });
        }
        let mut entries = Vec::with_capacity(values.len());
        for (part, value) in self.parts.iter().zip(values) {
            part.shape.check(value)?;
            let raw = match part.shape {
                ValueShape::Ecdsa { order_len } => ecdsa::to_raw(value.as_bytes(), order_len)?,
                ValueShape::Rsa { .. } | ValueShape::Ed25519 => value.as_bytes().to_vec(),
            };
            entries.push((part, to_base64url(&raw)));
        }
        match self.finish {
            Finish::Compact(payload) => {
                let (part, signature) = &entries[0];
                let parts: [&[u8]; 5] = [
                    part.protected.as_bytes(),
                    b".",
                    &payload,
                    b".",
                    signature.as_bytes(),
                ];
                Ok(parts.concat())
            }
            Finish::Json { general, payload } => {
                let (part, signature) = &entries[0];
                let members = part.members(signature);
                let payload = payload.map_or_else(String::new, |p| format!("\"payload\":{p},"));
                Ok(if general {
                    format!("{{{payload}\"signatures\":[{{{members}}}]}}")
                } else {
                    format!("{{{payload}{members}}}")
                }
                .into_bytes())
            }
            Finish::CoSign(jws) => {
                let (part, signature) = &entries[0];
                rewrite::add_signature(&jws, &format!("{{{}}}", part.members(signature)))
            }
            Finish::Countersign { mut jws, targets } => {
                for ((part, signature), target) in entries.iter().zip(&targets) {
                    let countersignature = format!("{{{}}}", part.members(signature));
                    jws = rewrite::add_component(&jws, target, "cSig", &countersignature)?;
                }
                Ok(jws)
            }
        }
    }
}
