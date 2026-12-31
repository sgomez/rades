//! What the caller may fetch to change a verdict.

use std::collections::HashSet;
use std::sync::Arc;

use der::asn1::ObjectIdentifier;
use x509_cert::ext::pkix::name::{DistributionPointName, GeneralName};
use x509_cert::ext::pkix::{AuthorityInfoAccessSyntax, CrlDistributionPoints};

use super::{FindingKind, Gaps, Verdict};
use crate::Certificate;

const ID_AD_OCSP: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.1");
const ID_AD_CA_ISSUERS: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.2");

/// Something that would change a verdict if the caller fetched it and gave it as
/// [`ValidationMaterial`](super::ValidationMaterial), with the URLs its certificate names, as
/// written there: `ldap` ones included, and possibly none.
///
/// Nothing is asked for without trust anchors, nor for a signature or time stamp that is
/// `TOTAL-FAILED`, has a revoked certificate in its chain or could not be checked against what it
/// signs. Data that is stale or was rejected is asked for again. A signing certificate that the
/// signature does not carry is not asked for: only its
/// [`NoSigningCertificateFound`](FindingKind::NoSigningCertificateFound) tells. What a relaxed
/// constraint forgives is asked for too.
///
/// # Fetching
///
/// rades opens no connection. Fetch what is missing, add it and validate again: each round may ask
/// for more, as the chain grows. It ends when nothing is missing or a round adds nothing new, which
/// leaves only entries already asked for.
///
/// **The URLs come from someone else's certificates**, which anybody can make up. Decide where you
/// connect: allow only the schemes you expect, refuse the addresses of your own network, also after a
/// redirect, and limit the time, the size of each answer and the number of rounds. Whoever serves a
/// URL learns that you are validating.
///
/// ```
/// use std::time::Duration;
///
/// use rades::ocsp::OcspRequest;
/// use rades::rand_core::CryptoRng;
/// use rades::validation::{Context, MissingMaterial, ValidationMaterial, ValidationReport};
/// use rades::{Certificate, Crl, Error, cades};
///
/// /// `get` and `post` are your HTTP client, with those limits: `None` if they fetch nothing.
/// fn validate(
///     signature: &[u8],
///     anchors: &[Certificate],
///     now: Duration,
///     rng: &mut impl CryptoRng,
///     get: impl Fn(&str) -> Option<Vec<u8>>,
///     post: impl Fn(&str, &[u8]) -> Option<Vec<u8>>,
/// ) -> Result<ValidationReport, Error> {
///     let signature = cades::decode(signature)?;
///     let mut material = ValidationMaterial::new();
///     let mut asked = Vec::new();
///     loop {
///         let context = Context::new(now).trust_anchors(anchors).material(&material);
///         let report = signature.validate(&context);
///         let mut missing = report.missing();
///         missing.retain(|entry| !asked.contains(entry));
///         if missing.is_empty() {
///             return Ok(report);
///         }
///         for entry in &missing {
///             match entry {
///                 MissingMaterial::Issuer { urls, .. } => {
///                     for download in urls.iter().filter_map(|url| get(url)) {
///                         // What cannot be read is as if it had not been fetched.
///                         let _ = material.add_ca_issuers(&download);
///                     }
///                 }
///                 MissingMaterial::RevocationData { certificate, issuer, ocsp_urls, crl_urls } => {
///                     for url in ocsp_urls {
///                         let request = OcspRequest::new(certificate, issuer, rng)?;
///                         let response = post(url, request.as_bytes());
///                         if let Some(Ok(response)) = response.map(|r| request.check(&r)) {
///                             material.add_ocsp_response(response);
///                         }
///                     }
///                     for download in crl_urls.iter().filter_map(|url| get(url)) {
///                         if let Ok(crl) = Crl::from_der(&download) {
///                             material.add_crl(crl);
///                         }
///                     }
///                 }
///                 _ => {}
///             }
///         }
///         asked.append(&mut missing);
///     }
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum MissingMaterial {
    /// The certificate of the CA that issued one, whose chain ends there without a trust anchor.
    Issuer {
        /// The certificate whose issuer is missing.
        certificate: Arc<Certificate>,
        /// Its `caIssuers` URLs, for
        /// [`add_ca_issuers`](super::ValidationMaterial::add_ca_issuers).
        urls: Vec<String>,
    },
    /// Whether a certificate was revoked: an OCSP response or a CRL is enough.
    RevocationData {
        /// The certificate: that of a signer, a TSA, a CA or an OCSP responder.
        certificate: Arc<Certificate>,
        /// That of the CA that issued it, for [`OcspRequest::new`](crate::ocsp::OcspRequest::new).
        issuer: Arc<Certificate>,
        /// The URLs of its OCSP responders.
        ocsp_urls: Vec<String>,
        /// The URLs of its CRL distribution points.
        crl_urls: Vec<String>,
    },
}

/// What the nodes of an input lack, each thing once.
#[derive(Default)]
pub(super) struct Missing {
    entries: Vec<MissingMaterial>,
    issuers: HashSet<[u8; 32]>,
    statuses: HashSet<[u8; 32]>,
}

impl Missing {
    pub(super) fn entries(self) -> Vec<MissingMaterial> {
        self.entries
    }

    /// Adds what a node with this verdict lacks.
    pub(super) fn add(&mut self, verdict: &Verdict, gaps: &Gaps) {
        if !verdict.may_change() {
            return;
        }
        for cause in verdict.causes().iter().chain(verdict.waived()) {
            match cause.kind() {
                FindingKind::NoCertificateChainFound => {
                    for certificate in &gaps.ends {
                        self.add_issuer(certificate);
                    }
                }
                FindingKind::RevocationDataMissing { certificate }
                | FindingKind::RevocationDataNotFresh { certificate, .. } => {
                    self.add_status(gaps, certificate);
                }
                // A CA that is no longer valid issues nothing else that counts.
                FindingKind::RevocationIssuerOutsideValidity {
                    certificate,
                    issuer,
                    ..
                } if !gaps.is_issuer(issuer, certificate) => self.add_status(gaps, certificate),
                _ => {}
            }
        }
    }

    fn add_issuer(&mut self, certificate: &Arc<Certificate>) {
        if self.issuers.insert(certificate.sha256()) {
            self.entries.push(MissingMaterial::Issuer {
                certificate: Arc::clone(certificate),
                urls: access_urls(certificate, ID_AD_CA_ISSUERS),
            });
        }
    }

    /// Adds the revocation data of the certificate `id` and of the responders that would tell it.
    fn add_status(&mut self, gaps: &Gaps, id: &[u8; 32]) {
        let Some(judged) = gaps.judged(id) else {
            return;
        };
        for certificate in std::iter::once(&judged.certificate).chain(&judged.responders) {
            if self.statuses.insert(certificate.sha256()) {
                self.entries.push(MissingMaterial::RevocationData {
                    certificate: Arc::clone(certificate),
                    issuer: Arc::clone(&judged.issuer),
                    ocsp_urls: access_urls(certificate, ID_AD_OCSP),
                    crl_urls: crl_urls(certificate),
                });
            }
        }
    }
}

/// The URLs of `method` in the `authorityInfoAccess` of `certificate`.
fn access_urls(certificate: &Certificate, method: ObjectIdentifier) -> Vec<String> {
    let tbs = certificate.inner().tbs_certificate();
    let access = tbs.get_extension::<AuthorityInfoAccessSyntax>();
    let access = access.ok().flatten().map(|(_, access)| access.0);
    let of_method = access.into_iter().flatten();
    let of_method = of_method.filter(|access| access.access_method == method);
    of_method
        .filter_map(|access| url(&access.access_location))
        .collect()
}

fn crl_urls(certificate: &Certificate) -> Vec<String> {
    let tbs = certificate.inner().tbs_certificate();
    let points = tbs.get_extension::<CrlDistributionPoints>();
    let points = points.ok().flatten().map(|(_, points)| points.0);
    let names = points.into_iter().flatten().filter_map(|point| {
        let DistributionPointName::FullName(names) = point.distribution_point? else {
            return None;
        };
        Some(names)
    });
    names.flatten().filter_map(|name| url(&name)).collect()
}

fn url(name: &GeneralName) -> Option<String> {
    match name {
        GeneralName::UniformResourceIdentifier(url) => Some(url.to_string()),
        _ => None,
    }
}
