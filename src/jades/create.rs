//! A `JAdES` B-B: the protected header written in phase 1, the signature value in phase 2.

use base64ct::{Base64, Encoding as _};
use der::Encode;

use super::{Options, Payload, Serialization, policy, sig_d};
use crate::certificate::{Curve, PublicKey};
use crate::json::{array, base64url, object, string};
use crate::signing::{ValueShape, value_shape};
use crate::{
    Certificate, CommitmentTypeIndication, DataToSign, DigestAlgorithm, Error, SignatureAlgorithm,
    SignatureValue, SigningTime, ecdsa,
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
/// - [`Error::UnencodedPayloadWithPeriod`] if an unencoded attached payload has a `.` and the
///   serialization is compact.
/// - [`Error::UnencodedPayloadNotUtf8`] if an unencoded attached payload is not UTF-8.
/// - [`Error::SigDWithoutReferences`] if a [`Payload::References`] names no document.
pub fn sign(
    payload: Payload<'_>,
    serialization: Serialization,
    certificate: &Certificate,
    algorithm: SignatureAlgorithm,
    signing_time: SigningTime,
    options: &Options,
) -> Result<PendingSignature, Error> {
    let Options {
        signature_policy,
        signature_policy_store,
        ..
    } = options;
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
    if let Some(place) = options.place_of_signing() {
        members.push(("sigPl", place.to_json()));
    }
    if let Some(policy) = signature_policy {
        members.push(("sigPId", policy::signature_policy_id(policy)?));
    }
    let etsi_u = signature_policy_store
        .as_ref()
        .map(|store| policy::store_component(store, signature_policy.as_ref(), serialization))
        .transpose()?
        .into_iter()
        .collect();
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
    })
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
        let protected = ("protected", string(&self.protected));
        let signature = ("signature", string(&signature));
        let unprotected = (!self.etsi_u.is_empty()).then(|| {
            let components = array(self.etsi_u.iter().map(|c| string(c)));
            ("header", object([("etsiU", components)]))
        });
        let parts = [Some(protected), unprotected, Some(signature)]
            .into_iter()
            .flatten();
        let members = if self.serialization == Serialization::General {
            vec![("signatures", array([object(parts)]))]
        } else {
            parts.collect()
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
