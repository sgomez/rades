//! A `JAdES` B-B: the protected header written in phase 1, the signature value in phase 2.

use base64ct::{Base64, Encoding as _};
use der::Encode;
use rand_core::CryptoRng;

use super::{Options, Payload, Serialization};
use crate::certificate::{Curve, PublicKey};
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
    shape: ValueShape,
    data_to_sign: Vec<DataToSign>,
}

/// Phase 1 of a B-B JWS over `payload`: its protected header carries `alg`, `iat`, the
/// certificate's `x5t#S256` and the certificate in `x5c`, and `b64` with `crit` for an unencoded
/// payload.
///
/// # Errors
/// - [`Error::AlgorithmMismatch`] or [`Error::UnsupportedCurve`] if `algorithm` does not fit the
///   certificate's key.
/// - [`Error::NoJwsAlgorithm`] if RFC 7518 has no `alg` for `algorithm`, as for SHA-3.
/// - [`Error::JwsCurveMismatch`] if the `ES*` identifier of `algorithm` names another curve than
///   the key's: `ES256` is P-256, `ES384` P-384 and `ES512` P-521.
/// - [`Error::UnencodedPayloadWithPeriod`] if an unencoded attached payload has a `.` and the
///   serialization is compact.
/// - [`Error::UnencodedPayloadNotUtf8`] if an unencoded attached payload is not UTF-8.
pub fn sign(
    payload: Payload<'_>,
    serialization: Serialization,
    certificate: &Certificate,
    algorithm: SignatureAlgorithm,
    signing_time: SigningTime,
    options: &Options,
) -> Result<PendingSignature, Error> {
    let unencoded = options.is_unencoded_payload();
    let (bytes, attached) = match payload {
        Payload::Attached(bytes) => (bytes, true),
        Payload::Detached(bytes) => (bytes, false),
    };
    if unencoded && attached {
        if std::str::from_utf8(bytes).is_err() {
            return Err(Error::UnencodedPayloadNotUtf8);
        }
        if serialization == Serialization::Compact && bytes.contains(&b'.') {
            return Err(Error::UnencodedPayloadWithPeriod);
        }
    }
    let shape = value_shape(certificate, algorithm)?;
    let alg = identifier(algorithm, certificate)?;
    let der = certificate.inner().to_der()?;
    let iat = signing_time.date_time().unix_duration().as_secs();
    let mut members = vec![
        ("alg", string(alg)),
        ("iat", iat.to_string()),
        (
            "x5t#S256",
            string(&base64url(&DigestAlgorithm::Sha256.digest(&der))),
        ),
        ("x5c", array([string(&Base64::encode_string(&der))])),
    ];
    if !options.commitments().is_empty() {
        members.push(("srCms", commitments(options.commitments())?));
    }
    if !options.content_time_stamps().is_empty() {
        let covered = signed_bytes(bytes, unencoded);
        members.push((
            "adoTst",
            content_time_stamps(options.content_time_stamps(), &covered)?,
        ));
    }
    if unencoded {
        members.push(("b64", "false".to_owned()));
        members.push(("crit", array([string("b64")])));
    }
    let protected = base64url(object(members).as_bytes());
    let signed = signed_bytes(bytes, unencoded);
    let input = [protected.as_bytes(), b".", &signed].concat();
    let written = attached
        .then(|| String::from_utf8(signed))
        .transpose()
        .map_err(|_| Error::UnencodedPayloadNotUtf8)?;
    Ok(PendingSignature {
        protected,
        payload: written,
        serialization,
        shape,
        data_to_sign: vec![DataToSign::new(input, algorithm)],
    })
}

/// The payload as the signing input carries it: as is when unencoded, base64url otherwise.
fn signed_bytes(payload: &[u8], unencoded: bool) -> Vec<u8> {
    if unencoded {
        payload.to_vec()
    } else {
        base64url(payload).into_bytes()
    }
}

/// The request for a content time stamp over `payload` (`adoTst`, TS 119 182-1, section 5.2.6):
/// its imprint is the digest of what the signing input carries as payload, base64url-encoded
/// unless `options` ask for an unencoded one.
///
/// [`TimeStampRequest::check`] turns the TSA's response into the token for
/// [`Options::content_time_stamp`].
///
/// # Errors
/// [`Error::DigestLength`] if the request cannot be built.
pub fn content_time_stamp_request(
    payload: Payload<'_>,
    options: &Options,
    algorithm: DigestAlgorithm,
    policy: Option<ObjectIdentifier>,
    rng: &mut impl CryptoRng,
) -> Result<TimeStampRequest, Error> {
    let (Payload::Attached(bytes) | Payload::Detached(bytes)) = payload;
    let covered = signed_bytes(bytes, options.is_unencoded_payload());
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
    let (identifier, curve) = match algorithm {
        RsaPkcs1v15(Sha256) => ("RS256", None),
        RsaPkcs1v15(Sha384) => ("RS384", None),
        RsaPkcs1v15(Sha512) => ("RS512", None),
        RsaPss(Sha256) => ("PS256", None),
        RsaPss(Sha384) => ("PS384", None),
        RsaPss(Sha512) => ("PS512", None),
        Ecdsa(Sha256) => ("ES256", Some(Curve::P256)),
        Ecdsa(Sha384) => ("ES384", Some(Curve::P384)),
        Ecdsa(Sha512) => ("ES512", Some(Curve::P521)),
        Ed25519 => ("EdDSA", None),
        _ => return Err(Error::NoJwsAlgorithm { algorithm }),
    };
    if let (Some(expected), PublicKey::Ec { curve }) = (curve, certificate.public_key()?) {
        if curve != expected {
            return Err(Error::JwsCurveMismatch {
                identifier,
                curve: curve.name(),
            });
        }
    }
    Ok(identifier)
}

impl PendingSignature {
    /// The data to sign: one, the JWS signing input.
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
        let [value] = values else {
            return Err(Error::SignatureValueCount {
                expected: 1,
                actual: values.len(),
            });
        };
        self.shape.check(value)?;
        let signature = base64url(&match self.shape {
            ValueShape::Ecdsa { order_len } => ecdsa::to_raw(value.as_bytes(), order_len)?,
            ValueShape::Rsa { .. } | ValueShape::Ed25519 => value.as_bytes().to_vec(),
        });
        if self.serialization == Serialization::Compact {
            let payload = self.payload.unwrap_or_default();
            return Ok(format!("{}.{payload}.{signature}", self.protected).into_bytes());
        }
        let (protected, signature) = (string(&self.protected), string(&signature));
        let members = if self.serialization == Serialization::General {
            let entry = object([("protected", protected), ("signature", signature)]);
            vec![("signatures", array([entry]))]
        } else {
            vec![("protected", protected), ("signature", signature)]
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
