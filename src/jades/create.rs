//! A `JAdES` B-B: the protected header written in phase 1, the signature value in phase 2.

use base64ct::{Base64, Encoding as _};
use der::Encode;
use rand_core::CryptoRng;

use super::countersign::Countersigned;
use super::rewrite::Splice;
use super::{Options, Payload, Serialization, policy, sig_d};
use x509_cert::ext::pkix::name::GeneralName;

use crate::certificate::{Curve, PublicKey};
use crate::cms::IssuerSerial;
use crate::json::{array, base64url, object, string};
use crate::signing::{ValueShape, value_shape};
use crate::time_stamp::{TimeStampRequest, TimeStampToken};
use crate::{
    Certificate, CommitmentTypeIndication, DataToSign, DigestAlgorithm, Error, ObjectIdentifier,
    SignatureAlgorithm, SignatureValue, SigningTime, ecdsa,
};

/// Phase 1 done: the data to sign, waiting for the signature value.
#[derive(Debug, Clone)]
pub struct PendingSignature {
    /// The base64url of the protected header.
    protected: String,
    /// The payload as the JWS writes it, `None` when detached.
    payload: Option<String>,
    serialization: Serialization,
    /// The base64url `etsiU` components of the unprotected header.
    etsi_u: Vec<String>,
    shape: ValueShape,
    data_to_sign: Vec<DataToSign>,
    /// The JWS a co-signature joins.
    co_signed: Option<Splice>,
    /// The JWS and the signatures a countersignature goes into, one for each data to sign.
    countersigned: Option<Countersigned>,
}

/// Phase 1 of a B-B JWS over `payload`: its protected header carries `alg`, `iat`, the
/// certificate's `x5t#S256` and the certificate in `x5c`, and `sigD` or `b64` with `crit` where the
/// payload needs them.
///
/// # Errors
/// - [`Error::AlgorithmMismatch`] or [`Error::UnsupportedCurve`] if `algorithm` does not fit the
///   certificate's key.
/// - [`Error::NoJwsAlgorithm`] if RFC 7518 has no `alg` for `algorithm`, as for SHA-3.
/// - [`Error::JwsCurveMismatch`] if the `ES*` identifier of `algorithm` names another curve than
///   the key's: `ES256` is P-256, `ES384` P-384 and `ES512` P-521.
/// - [`Error::JwsCertificateDigestIsSha256`] if `x5t#o` is asked with SHA-256, and
///   [`Error::JwsCertificateDigestIsSha1`] with SHA-1.
/// - [`Error::UnencodedPayloadWithPeriod`] if an unencoded attached payload has a `.` and the
///   serialization is compact.
/// - [`Error::UnencodedPayloadNotUtf8`] if an unencoded attached payload is not UTF-8.
/// - [`Error::ContentTypeWithSigD`] if `cty` is asked with a [`Payload::References`], and
///   [`Error::ContentTimeStampWithSigD`] if a content time stamp is.
/// - [`Error::SigDWithoutReferences`] if a [`Payload::References`] names no document.
pub fn sign(
    payload: Payload<'_>,
    serialization: Serialization,
    certificate: &Certificate,
    algorithm: SignatureAlgorithm,
    signing_time: SigningTime,
    options: &Options,
) -> Result<PendingSignature, Error> {
    let unencoded = options.is_unencoded_payload();
    let (signed, attached, sig_d) = match payload {
        Payload::References {
            mechanism,
            references,
        } => {
            let written = sig_d::write(
                mechanism,
                references,
                sig_d::hash_for(algorithm)?,
                unencoded,
            )?;
            (written.payload, false, Some(written.member))
        }
        Payload::Attached(bytes) | Payload::Detached(bytes) => {
            let attached = matches!(payload, Payload::Attached(_));
            if unencoded && attached {
                if std::str::from_utf8(bytes).is_err() {
                    return Err(Error::UnencodedPayloadNotUtf8);
                }
                if serialization == Serialization::Compact && bytes.contains(&b'.') {
                    return Err(Error::UnencodedPayloadWithPeriod);
                }
            }
            let signed = if unencoded {
                bytes.to_vec()
            } else {
                base64url(bytes).into_bytes()
            };
            (signed, attached, None)
        }
    };
    let shape = value_shape(certificate, algorithm)?;
    let alg = identifier(algorithm, certificate)?;
    let der = certificate.inner().to_der()?;
    let iat = signing_time.date_time().unix_duration().as_secs();
    let references = certificate_members(&der, options)?;
    let mut members = vec![("alg", string(alg)), ("iat", iat.to_string())];
    members.extend(references);
    if options.has_key_identifier() {
        members.push((
            "kid",
            string(&Base64::encode_string(&issuer_serial(certificate)?)),
        ));
    }
    if let Some(media_type) = options.media_type() {
        if sig_d.is_some() {
            return Err(Error::ContentTypeWithSigD);
        }
        members.push(("cty", string(media_type)));
    }
    if !options.commitments().is_empty() {
        members.push(("srCms", commitments(options.commitments())?));
    }
    if let Some(attributes) = options.signer_attributes_ref() {
        members.push(("srAts", super::attributes::write(attributes)?));
    }
    if !options.content_time_stamps().is_empty() {
        if sig_d.is_some() {
            return Err(Error::ContentTimeStampWithSigD);
        }
        members.push((
            "adoTst",
            content_time_stamps(options.content_time_stamps(), &signed)?,
        ));
    }
    if let Some(place) = options.place_of_signing() {
        members.push(("sigPl", place.to_json()));
    }
    let etsi_u = signature_policy(options, serialization, &mut members)?;
    let mut critical = Vec::new();
    if let Some(member) = sig_d {
        members.push(("sigD", member));
        critical.push(string("sigD"));
    }
    if unencoded {
        members.push(("b64", "false".to_owned()));
        critical.insert(0, string("b64"));
    }
    if !critical.is_empty() {
        members.push(("crit", array(critical)));
    }
    let protected = base64url(object(members).as_bytes());
    let input = [protected.as_bytes(), b".", &signed].concat();
    let written = attached
        .then(|| String::from_utf8(signed))
        .transpose()
        .map_err(|_| Error::UnencodedPayloadNotUtf8)?;
    Ok(PendingSignature {
        protected,
        payload: written,
        serialization,
        etsi_u,
        shape,
        data_to_sign: vec![DataToSign::new(input, algorithm)],
        co_signed: None,
        countersigned: None,
    })
}

/// `sigPId` into `members`, and the `etsiU` components of `sigPSt`.
fn signature_policy(
    options: &Options,
    serialization: Serialization,
    members: &mut Vec<(&'static str, String)>,
) -> Result<Vec<String>, Error> {
    let Options {
        signature_policy,
        signature_policy_store,
        ..
    } = options;
    if let Some(policy) = signature_policy {
        members.push(("sigPId", policy::signature_policy_id(policy)?));
    }
    signature_policy_store
        .as_ref()
        .map(|store| policy::store_component(store, signature_policy.as_ref(), serialization))
        .transpose()
        .map(|component| component.into_iter().collect())
}

/// The request for a content time stamp over `payload` (`adoTst`, TS 119 182-1, section 5.2.6):
/// its imprint is the digest of what the signing input carries as payload, base64url-encoded
/// unless `options` ask for an unencoded one.
///
/// [`TimeStampRequest::check`] turns the TSA's response into the token for
/// [`Options::content_time_stamp`].
///
/// # Errors
/// - [`Error::ContentTimeStampWithSigD`] if `payload` is a [`Payload::References`].
/// - [`Error::DigestLength`] if the request cannot be built.
pub fn content_time_stamp_request(
    payload: Payload<'_>,
    options: &Options,
    algorithm: DigestAlgorithm,
    policy: Option<ObjectIdentifier>,
    rng: &mut impl CryptoRng,
) -> Result<TimeStampRequest, Error> {
    let (Payload::Attached(bytes) | Payload::Detached(bytes)) = payload else {
        return Err(Error::ContentTimeStampWithSigD);
    };
    let covered = if options.is_unencoded_payload() {
        bytes.to_vec()
    } else {
        base64url(bytes).into_bytes()
    };
    TimeStampRequest::new(algorithm, &algorithm.digest(&covered), policy, rng)
}

/// `adoTst`: a `tstContainer` of the tokens, each checked to be over `covered`.
fn content_time_stamps(tokens: &[TimeStampToken], covered: &[u8]) -> Result<String, Error> {
    let entries = tokens
        .iter()
        .map(|token| {
            if !token.is_over(covered) {
                return Err(Error::ContentTimeStampMismatch);
            }
            Ok(object([(
                "val",
                string(&Base64::encode_string(&token.to_der()?)),
            )]))
        })
        .collect::<Result<Vec<_>, Error>>()?;
    Ok(object([("tstTokens", array(entries))]))
}

/// The certificate reference, `x5t#S256` or `x5t#o`, and `x5c` with the chain after the signer's.
fn certificate_members(
    der: &[u8],
    options: &Options,
) -> Result<Vec<(&'static str, String)>, Error> {
    let reference = match options.certificate_digest() {
        None => (
            "x5t#S256",
            string(&base64url(&DigestAlgorithm::Sha256.digest(der))),
        ),
        Some(DigestAlgorithm::Sha256) => return Err(Error::JwsCertificateDigestIsSha256),
        Some(DigestAlgorithm::Sha1) => return Err(Error::JwsCertificateDigestIsSha1),
        Some(digest) => (
            "x5t#o",
            object([
                ("digAlg", string(hash_name(digest))),
                ("digVal", string(&base64url(&digest.digest(der)))),
            ]),
        ),
    };
    let mut x5c = vec![string(&Base64::encode_string(der))];
    for certificate in options.chain() {
        x5c.push(string(&Base64::encode_string(
            &certificate.inner().to_der()?,
        )));
    }
    Ok(vec![reference, ("x5c", array(x5c))])
}

/// The IANA "Named Information Hash Algorithm Registry" name (TS 119 182-1, section 5.2.2.2).
fn hash_name(digest: DigestAlgorithm) -> &'static str {
    match digest {
        DigestAlgorithm::Sha1 => "sha-1",
        DigestAlgorithm::Sha256 => "sha-256",
        DigestAlgorithm::Sha384 => "sha-384",
        DigestAlgorithm::Sha512 => "sha-512",
        DigestAlgorithm::Sha3_256 => "sha3-256",
        DigestAlgorithm::Sha3_384 => "sha3-384",
        DigestAlgorithm::Sha3_512 => "sha3-512",
    }
}

/// The DER `IssuerSerial` (RFC 5035) of the certificate, as DSS writes `kid`.
fn issuer_serial(certificate: &Certificate) -> Result<Vec<u8>, Error> {
    let tbs = certificate.inner().tbs_certificate();
    Ok(IssuerSerial {
        issuer: vec![GeneralName::DirectoryName(tbs.issuer().clone())],
        serial_number: tbs.serial_number().clone(),
    }
    .to_der()?)
}

/// `srCms`: each type as its URI, or `urn:oid:` for an OID alone (TS 119 182-1, section 5.2.3).
fn commitments(commitments: &[CommitmentTypeIndication]) -> Result<String, Error> {
    let entries = commitments
        .iter()
        .map(|commitment| {
            if !commitment.qualifiers().is_empty() {
                return Err(Error::JwsCommitmentQualifier);
            }
            let kind = commitment.commitment_type();
            let id = match (kind.uri(), kind.oid()) {
                (Some(uri), _) => uri.to_owned(),
                (None, Some(oid)) => format!("urn:oid:{oid}"),
                (None, None) => return Err(Error::CommitmentTypeWithoutOid),
            };
            Ok(object([("commId", object([("id", string(&id))]))]))
        })
        .collect::<Result<Vec<_>, Error>>()?;
    Ok(array(entries))
}

/// The `alg` of RFC 7518, section 3.1, and of RFC 8037 for Ed25519.
fn identifier(
    algorithm: SignatureAlgorithm,
    certificate: &Certificate,
) -> Result<&'static str, Error> {
    use DigestAlgorithm::{Sha256, Sha384, Sha512};
    use SignatureAlgorithm::{Ecdsa, Ed25519, RsaPkcs1v15, RsaPss};
    let identifier = match algorithm {
        RsaPkcs1v15(Sha256) => "RS256",
        RsaPkcs1v15(Sha384) => "RS384",
        RsaPkcs1v15(Sha512) => "RS512",
        RsaPss(Sha256) => "PS256",
        RsaPss(Sha384) => "PS384",
        RsaPss(Sha512) => "PS512",
        Ecdsa(Sha256) => "ES256",
        Ecdsa(Sha384) => "ES384",
        Ecdsa(Sha512) => "ES512",
        Ed25519 => "EdDSA",
        _ => return Err(Error::NoJwsAlgorithm { algorithm }),
    };
    if let (Some(expected), PublicKey::Ec { curve }) =
        (named_curve(algorithm), certificate.public_key()?)
    {
        if curve != expected {
            return Err(Error::JwsCurveMismatch {
                identifier,
                curve: curve.name(),
            });
        }
    }
    Ok(identifier)
}

/// The curve the `ES*` identifier of `algorithm` names (RFC 7518, section 3.4).
pub(super) fn named_curve(algorithm: SignatureAlgorithm) -> Option<Curve> {
    match algorithm {
        SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256) => Some(Curve::P256),
        SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha384) => Some(Curve::P384),
        SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha512) => Some(Curve::P521),
        _ => None,
    }
}

impl PendingSignature {
    pub(super) fn co_signing(self, jws: Splice) -> Self {
        Self {
            co_signed: Some(jws),
            ..self
        }
    }

    /// One pending signature for it and `others`, which differ only in their data to sign.
    pub(super) fn countersigning(
        mut self,
        others: Vec<Self>,
        countersigned: Countersigned,
    ) -> Self {
        self.data_to_sign
            .extend(others.into_iter().flat_map(|other| other.data_to_sign));
        self.countersigned = Some(countersigned);
        self
    }

    /// The data to sign: the JWS signing input, one for each countersignature.
    #[must_use]
    pub fn data_to_sign(&self) -> &[DataToSign] {
        &self.data_to_sign
    }

    /// Phase 2: the JWS bytes with the signature value; an ECDSA value, given as a DER
    /// `ECDSA-Sig-Value`, is written as `R ‖ S` of the curve's length (RFC 7518, section 3.4).
    ///
    /// # Errors
    /// [`Error::SignatureValueCount`], [`Error::SignatureValueLength`] or
    /// [`Error::InvalidEcdsaSignature`] if the values have the wrong count or shape.
    pub fn complete(self, values: &[SignatureValue]) -> Result<Vec<u8>, Error> {
        if values.len() != self.data_to_sign.len() {
            return Err(Error::SignatureValueCount {
                expected: self.data_to_sign.len(),
                actual: values.len(),
            });
        }
        let signatures = values
            .iter()
            .map(|value| {
                self.shape.check(value)?;
                Ok(base64url(&match self.shape {
                    ValueShape::Ecdsa { order_len } => ecdsa::to_raw(value.as_bytes(), order_len)?,
                    ValueShape::Rsa { .. } | ValueShape::Ed25519 => value.as_bytes().to_vec(),
                }))
            })
            .collect::<Result<Vec<_>, Error>>()?;
        if let Some(countersigned) = self.countersigned {
            return countersigned.complete(&self.protected, &self.etsi_u, &signatures);
        }
        let signature = &signatures[0];
        if self.serialization == Serialization::Compact {
            let payload = self.payload.unwrap_or_default();
            return Ok(format!("{}.{payload}.{signature}", self.protected).into_bytes());
        }
        let protected = ("protected", string(&self.protected));
        let signature = ("signature", string(signature));
        let unprotected = (!self.etsi_u.is_empty()).then(|| {
            let components = array(self.etsi_u.iter().map(|c| string(c)));
            ("header", object([("etsiU", components)]))
        });
        let parts: Vec<_> = [Some(protected), unprotected, Some(signature)]
            .into_iter()
            .flatten()
            .collect();
        if let Some(jws) = self.co_signed {
            return Ok(jws.join(&object(parts)));
        }
        let members = if self.serialization == Serialization::General {
            vec![("signatures", array([object(parts)]))]
        } else {
            parts
        };
        let payload = self.payload.map(|payload| ("payload", string(&payload)));
        Ok(object(payload.into_iter().chain(members)).into_bytes())
    }
}

impl crate::Pending for PendingSignature {
    type Output = Vec<u8>;

    fn data_to_sign(&self) -> &[DataToSign] {
        PendingSignature::data_to_sign(self)
    }

    fn complete(self, values: &[SignatureValue]) -> Result<Vec<u8>, Error> {
        PendingSignature::complete(self, values)
    }
}
