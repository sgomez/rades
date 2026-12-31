//! Basic validation of the signatures of a JWS.

use std::time::Duration;

use base64ct::{Base64, Encoding as _};
use der::Decode;

use super::co_sign::HTTP_HEADERS;
use super::create::named_curve;
use super::read::base64_either;
use super::{ClaimedTime, Jws, Mechanism, Signature, sig_d};
use crate::certificate::PublicKey;
use crate::cms::IssuerSerial;
use crate::json::{self, Value, base64url};
use crate::validation::{
    Chains, Context, Digested, FindingKind, HashFunction, InputContext, Material, ReadAlgorithm,
    Scheme, SignatureReport, SignatureSummary, SignedObject, ValidationReport, Verification,
    acceptance, chronology, judge_certificate, judge_hash, judge_time_stamps, judge_value, verify,
};
use crate::{Certificate, SignatureAlgorithm, ecdsa};

impl Jws {
    /// Validates each signature, and its countersignatures, at the time of `context`: over the
    /// attached payload or else the detached content of `context`, one or those `sigD` names.
    ///
    /// The payload of an `HttpHeaders` `sigD` is the detached content, already built by the caller.
    #[must_use]
    pub fn validate(&self, context: &Context<'_>) -> ValidationReport {
        let chains = Chains::new(context);
        let context = InputContext::new(context, &chains);
        ValidationReport::new(
            self.signatures()
                .iter()
                .map(|signature| {
                    let payload = SignedPayload::new(signature, self.payload(), &context);
                    let carried = context.pool(|| signature.carried_certificates());
                    let context = context.carrying(&carried);
                    report(signature, &SignedObject::Content, payload, &context)
                })
                .collect(),
        )
    }
}

impl Signature {
    /// What the signature says of itself, without verifying it; a signing time outside the
    /// protected header is not a claim of the signer.
    #[must_use]
    pub fn summary(&self) -> SignatureSummary {
        let certificate = self.signing_certificate();
        let claimed_signing_time = self
            .signing_time()
            .filter(|time| {
                self.is_signed(match time {
                    ClaimedTime::Iat(_) => "iat",
                    ClaimedTime::SigT(_) => "sigT",
                })
            })
            .map(|claimed| claimed.time().date_time().unix_duration());
        SignatureSummary {
            claimed_signing_time,
            algorithm: ReadAlgorithm::new(self.scheme(), certificate.as_ref()),
            signing_certificate: certificate,
            signature_time_stamp: self.signature_time_stamp_values().tokens.into_iter().next(),
        }
    }

    /// The scheme `alg` names, or `alg` itself if rades does not compute it.
    fn scheme(&self) -> Result<Scheme, String> {
        match self.algorithm() {
            Some(SignatureAlgorithm::RsaPkcs1v15(digest)) => Ok(Scheme::RsaPkcs1v15(digest.into())),
            Some(SignatureAlgorithm::RsaPss(digest)) => Ok(Scheme::RsaPss {
                digest: digest.into(),
                salt_len: digest.output_len(),
            }),
            Some(SignatureAlgorithm::Ecdsa(digest)) => Ok(Scheme::Ecdsa(digest.into())),
            Some(SignatureAlgorithm::Ed25519) => Ok(Scheme::Ed25519),
            None => Err(self.alg().unwrap_or_default().to_owned()),
        }
    }

    /// The certificate of the signed digest or, failing it, the first of `x5c`.
    fn signing_certificate(&self) -> Option<Certificate> {
        let referenced = self
            .certificate_reference()
            .filter(|reference| reference.hash.is_ok())
            .and_then(|reference| {
                let mut carried = self.certificates().to_vec();
                carried.extend(self.unsigned_certificates());
                carried
                    .into_iter()
                    .find(|certificate| reference.binds(certificate) == Some(true))
            });
        referenced.or_else(|| self.certificates().first().cloned())
    }

    /// The certificates of the `x5c` and `xVals` components.
    fn unsigned_certificates(&self) -> Vec<Certificate> {
        let read = |text: &Value| {
            let der = Base64::decode_vec(text.as_str()?).ok()?;
            Certificate::from_der(&der).ok()
        };
        let mut certificates = Vec::new();
        for component in self.components() {
            let Some(name @ ("x5c" | "xVals")) = component.name() else {
                continue;
            };
            let Ok(root) = json::parse(component.json()) else {
                continue;
            };
            let entries = root.get(name).and_then(Value::as_array).unwrap_or_default();
            certificates.extend(entries.iter().filter_map(|entry| match name {
                "x5c" => read(entry),
                _ => read(entry.get("x509Cert")?.get("val")?),
            }));
        }
        certificates
    }

    /// The certificates of the signature, of its time stamps and of its countersignatures.
    fn carried_certificates(&self) -> Vec<Certificate> {
        let mut certificates = self.certificates().to_vec();
        certificates.extend(self.unsigned_certificates());
        certificates.extend(self.content_time_stamp_values().certificates());
        certificates.extend(self.signature_time_stamp_values().certificates());
        let nested = self.countersignatures().iter();
        certificates.extend(nested.flat_map(Self::carried_certificates));
        certificates
    }

    /// The signed digest of the signing certificate: of several, the first.
    fn certificate_reference(&self) -> Option<CertificateReference> {
        if self.is_signed("x5t#S256") {
            return Some(CertificateReference {
                hash: Ok(HashFunction::Sha256),
                digest: self.x5t_s256()?,
            });
        }
        let digest = if self.is_signed("x5t#o") {
            self.x5t_o()?
        } else if self.is_signed("sigX5ts") {
            self.sig_x5ts().into_iter().next()?
        } else {
            return None;
        };
        Some(CertificateReference {
            hash: hash_function(digest.digest_method()),
            digest: digest.digest().to_vec(),
        })
    }
}

/// A signed digest of the signing certificate, and its hash function or the name of one rades
/// does not compute.
struct CertificateReference {
    hash: Result<HashFunction, String>,
    digest: Vec<u8>,
}

impl CertificateReference {
    /// `None` if rades does not compute the digest.
    fn binds(&self, certificate: &Certificate) -> Option<bool> {
        let hash = self.hash.as_ref().ok()?;
        Some(hash.digest(certificate.der()) == self.digest)
    }
}

/// The hash function of an identifier of TS 119 182-1 (`S256`) or of the IANA "Named Information
/// Hash Algorithm Registry" (`sha-256`); the name itself if rades does not compute it.
fn hash_function(name: &str) -> Result<HashFunction, String> {
    Ok(match name {
        "S224" => HashFunction::Sha224,
        "S256" | "sha-256" => HashFunction::Sha256,
        "S384" | "sha-384" => HashFunction::Sha384,
        "S512" | "sha-512" => HashFunction::Sha512,
        "S3-256" | "sha3-256" => HashFunction::Sha3_256,
        "S3-384" | "sha3-384" => HashFunction::Sha3_384,
        "S3-512" | "sha3-512" => HashFunction::Sha3_512,
        _ => return Err(name.to_owned()),
    })
}

/// What a signature signs besides its protected header.
struct SignedPayload {
    /// As the signing input has it; `None` if part of it is missing.
    octets: Option<Vec<u8>>,
    /// What a content time stamp covers: the payload or every document of `sigD`.
    stamped: Option<Vec<u8>>,
    /// What is missing, or differs from its own digest.
    findings: Vec<FindingKind>,
}

impl SignedPayload {
    fn new(signature: &Signature, attached: Option<&[u8]>, context: &Context<'_>) -> Self {
        let octets = |bytes: &[u8]| sig_d::octets(bytes, !signature.b64());
        let mechanism = signature
            .get("sigD")
            .filter(|_| signature.is_signed("sigD"))
            .map(|sig_d| sig_d.get("mId").and_then(Value::as_str));
        let missing = |object| FindingKind::SignedDataNotFound { object };
        if matches!(mechanism, None | Some(Some(HTTP_HEADERS))) {
            let octets = attached.or(context.content()).map(octets);
            let missing = octets.is_none().then(|| missing(SignedObject::Content));
            return Self {
                stamped: octets.clone(),
                octets,
                findings: missing.into_iter().collect(),
            };
        }
        // `sigD` describes a detached payload, so one attached beside it is what the value covers.
        let attached = attached.filter(|bytes| !bytes.is_empty()).map(octets);
        let Some(sig_d) = signature.sig_d() else {
            return Self {
                octets: attached,
                stamped: None,
                findings: vec![missing(SignedObject::Content)],
            };
        };
        let mut findings = Vec::new();
        let mut documents = Vec::new();
        let mut stamped = Some(Vec::new());
        for (position, uri) in sig_d.uris().iter().enumerate() {
            let object = SignedObject::Reference { uri: uri.clone() };
            let Some(document) = context
                .document(Some(uri), sig_d.uris().len() == 1)
                .map(octets)
            else {
                findings.push(missing(object));
                stamped = None;
                continue;
            };
            if let Some(stamped) = &mut stamped {
                stamped.extend_from_slice(&document);
            }
            match sig_d.mechanism() {
                Mechanism::ObjectIdByUri if attached.is_some() => findings.push(missing(object)),
                Mechanism::ObjectIdByUri => documents.extend(document),
                Mechanism::ObjectIdByUriHash => {
                    // Of a hash rades does not compute, `judge_algorithms` says so.
                    let hash = hash_function(sig_d.hash_method().unwrap_or_default());
                    let expected = &sig_d.hash_values()[position];
                    if hash.is_ok_and(|hash| hash.digest(&document) != *expected) {
                        findings.push(FindingKind::HashFailure { object });
                    }
                }
            }
        }
        let is_complete = sig_d.mechanism() == Mechanism::ObjectIdByUriHash || findings.is_empty();
        Self {
            octets: attached.or(is_complete.then_some(documents)),
            stamped,
            findings,
        }
    }

    /// The raw octets of the signature value `countersignature` covers, whatever payload it has.
    fn countersigned(countersignature: &Signature, value: &[u8]) -> Self {
        let octets = sig_d::octets(value, !countersignature.b64());
        Self {
            stamped: Some(octets.clone()),
            octets: Some(octets),
            findings: Vec::new(),
        }
    }
}

/// The report of a signature of `object`.
fn report(
    signature: &Signature,
    object: &SignedObject,
    payload: SignedPayload,
    context: &InputContext<'_>,
) -> SignatureReport {
    let mut summary = signature.summary();
    let reference = signature.certificate_reference();
    let referenced = reference
        .as_ref()
        .and_then(|reference| Some((*reference.hash.as_ref().ok()?, &reference.digest[..])));
    let certificate = context.signing_certificate(summary.signing_certificate(), referenced);
    let certificate = certificate.cloned();
    summary.algorithm = ReadAlgorithm::new(signature.scheme(), certificate.as_ref());
    summary.signing_certificate.clone_from(&certificate);
    let certificate = certificate.as_ref();
    let mut kinds = payload.findings;
    kinds.extend(check_identification(signature, certificate));
    if let (Some(certificate), Some(octets)) = (certificate, &payload.octets) {
        kinds.extend(check_value(signature, certificate, octets));
    }
    kinds.extend(judge_algorithms(signature, certificate, context.now()));
    let chain = context.signer_chain(certificate);
    kinds.extend(chain.as_ref().err().cloned());
    let mut findings: Vec<_> = kinds
        .into_iter()
        .map(|kind| context.finding(kind))
        .collect();
    findings.extend(acceptance(&summary, context));
    let stamped = payload.stamped.as_deref().map(Digested::new);
    let content_time_stamps = judge_time_stamps(
        &signature.content_time_stamp_values(),
        object,
        stamped.as_ref(),
        context,
    );
    let covered = base64url(signature.signature_value());
    let signature_time_stamps = judge_time_stamps(
        &signature.signature_time_stamp_values(),
        &SignedObject::SignatureValue,
        Some(&Digested::new(covered.as_bytes())),
        context,
    );
    findings.extend(chronology(
        certificate,
        &content_time_stamps,
        &signature_time_stamps,
    ));
    let countersignatures = signature
        .countersignatures()
        .iter()
        .map(|countersignature| {
            let value = signature.signature_value();
            let payload = SignedPayload::countersigned(countersignature, value);
            let object = SignedObject::CountersignedValue;
            report(countersignature, &object, payload, context)
        })
        .collect();
    SignatureReport {
        coverage: None,
        summary,
        findings,
        chain: chain.ok(),
        content_time_stamps,
        signature_time_stamps,
        countersignatures,
    }
}

/// The signing certificate against what the protected header says of it.
fn check_identification(
    signature: &Signature,
    certificate: Option<&Certificate>,
) -> Vec<FindingKind> {
    let reference = signature.certificate_reference();
    let mut kinds = Vec::new();
    if reference.is_none() && !signature.is_signed("x5c") {
        kinds.push(FindingKind::NoSigningCertificateReference);
    }
    if signature.is_signed("sigX5ts")
        && (signature.is_signed("x5t#S256") || signature.is_signed("x5t#o"))
    {
        kinds.push(FindingKind::SeveralSigningCertificateReferences);
    }
    let Some(certificate) = certificate else {
        kinds.push(FindingKind::NoSigningCertificateFound);
        return kinds;
    };
    if reference.is_some_and(|reference| reference.binds(certificate) == Some(false)) {
        kinds.push(FindingKind::NoSigningCertificateFound);
    }
    if key_identifier(signature).is_some_and(|kid| !kid.names(certificate)) {
        kinds.push(FindingKind::KeyIdentifierMismatch);
    }
    kinds
}

/// The `IssuerSerial` of a signed `kid`; `None` if it is anything else, which names no certificate.
fn key_identifier(signature: &Signature) -> Option<IssuerSerial> {
    let kid = signature.kid().filter(|_| signature.is_signed("kid"))?;
    IssuerSerial::from_der(&base64_either(kid)?).ok()
}

/// Without a scheme rades computes there is nothing to verify with: [`judge_algorithms`] says so.
fn check_value(
    signature: &Signature,
    certificate: &Certificate,
    payload: &[u8],
) -> Vec<FindingKind> {
    let Ok(scheme) = signature.scheme() else {
        return Vec::new();
    };
    let protected = base64url(signature.protected_header());
    let input = [protected.as_bytes(), b".", payload].concat();
    let value = match (scheme, certificate.public_key()) {
        // A value that is not `R ‖ S` on the curve `alg` names becomes an empty one, which never
        // verifies.
        (Scheme::Ecdsa(_), Ok(key)) => match key {
            PublicKey::Ec { curve }
                if signature.algorithm().and_then(named_curve) == Some(curve) =>
            {
                ecdsa::from_raw(signature.signature_value(), curve.order_len()).unwrap_or_default()
            }
            _ => Vec::new(),
        },
        _ => signature.signature_value().to_vec(),
    };
    match verify(certificate, scheme, &Digested::new(&input), &value) {
        Verification::Verified => Vec::new(),
        Verification::Failed => vec![
            FindingKind::HashFailure {
                object: SignedObject::SigningInput,
            },
            FindingKind::SigCryptoFailure,
        ],
        Verification::Unsupported(oid) => vec![FindingKind::UnsupportedAlgorithm {
            material: Material::SignatureValue,
            algorithm: oid.to_string(),
        }],
    }
}

/// What the algorithm of each piece of material is worth at `now`, whether or not it was checked.
fn judge_algorithms(
    signature: &Signature,
    certificate: Option<&Certificate>,
    now: Duration,
) -> Vec<FindingKind> {
    let mut kinds = judge_value(signature.scheme(), certificate, now);
    let sig_d = signature.sig_d().filter(|_| signature.is_signed("sigD"));
    if let Some(method) = sig_d.as_ref().and_then(sig_d::SigD::hash_method) {
        let hash = hash_function(method);
        kinds.extend(judge_hash(hash, Material::MessageDigest, now));
    }
    if let Some(reference) = signature.certificate_reference() {
        let material = Material::SigningCertificateReference;
        kinds.extend(judge_hash(reference.hash, material, now));
    }
    if let Some(certificate) = certificate {
        kinds.extend(judge_certificate(certificate, now));
    }
    kinds
}
