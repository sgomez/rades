//! The status of the certificates of a chain, from the CRLs of the material (RFC 5280, section 6.3)
//! and its OCSP responses (RFC 6960).
//!
//! Only the CA that issued a certificate, or an OCSP responder that it issued directly, signs data
//! that counts for it, so none needs one more chain.

use std::cell::{OnceCell, RefCell};
use std::cmp::Reverse;
use std::collections::HashMap;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use der::Decode;
use der::asn1::{GeneralizedTime, ObjectIdentifier};
use x509_cert::Version;
use x509_cert::ext::pkix::KeyUsage;
use x509_cert::spki::AlgorithmIdentifierOwned;

use super::freshness::{fresh_until, is_fresh};
use super::name::NameKey;
use super::ocsp::{Answer, Signer};
use super::path::is_exempt;
use super::result::{Data, Dates};
use super::{Candidate, Chains, Id, VERIFICATION, scope};
use crate::crl::CrlEntry;
use crate::ocsp::{OcspEntry, OcspStatus};
use crate::validation::acceptance::valid_at;
use crate::validation::algorithm::scheme_of;
use crate::validation::end_dates::{judge_certificate, judge_signature_by};
use crate::validation::{
    Digested, FindingKind, Material, RevocationDataFault, Verification, verify,
};
use crate::{Certificate, Crl, RevocationReason};

pub(super) const ID_EXPIRED_CERTS_ON_CRL: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.5.29.60");
/// The octets of revocation data that take as much of the work limit as comparing two certificates.
pub(super) const OCTETS: usize = 8192;

/// A CRL of the material.
struct Listed {
    crl: Crl,
    id: OnceCell<Id>,
    /// Whether the key of each certificate made its signature, or why that is not known.
    verified: RefCell<HashMap<Id, Result<(), RevocationDataFault>>>,
}

impl Listed {
    fn id(&self) -> Id {
        *self.id.get_or_init(|| self.crl.sha256())
    }

    /// What reading it whole takes of the work limit.
    fn cost(&self) -> usize {
        self.crl.as_bytes().len() / OCTETS
    }
}

/// The CRLs of the material by their issuer.
#[derive(Default)]
pub(super) struct Crls(HashMap<NameKey, Vec<Listed>>);

impl Crls {
    pub(super) fn of(crls: &[Crl]) -> Self {
        let mut by_issuer: HashMap<_, Vec<_>> = HashMap::new();
        for crl in crls {
            let listed = Listed {
                crl: crl.clone(),
                id: OnceCell::new(),
                verified: RefCell::default(),
            };
            let of_issuer = by_issuer.entry(NameKey::of(crl.issuer_name())).or_default();
            of_issuer.push(listed);
        }
        Self(by_issuer)
    }

    /// Those that may list `certificate`: of its issuer, or an indirect one of whom it names.
    fn about(&self, certificate: &Candidate) -> Vec<&Listed> {
        let own = self.0.get(&certificate.issuer).into_iter().flatten();
        let mut named = scope::crl_issuers(&certificate.certificate);
        named.retain(|issuer| *issuer != certificate.issuer);
        let others = named.iter().filter_map(|issuer| self.0.get(issuer));
        let indirect = others.flatten().filter(|listed| listed.crl.is_indirect());
        own.chain(indirect).collect()
    }
}

/// Data that counts for a certificate.
enum Acceptable<'c> {
    Crl(&'c Listed),
    Ocsp(&'c Answer, &'c OcspEntry, Signer<'c>),
}

impl Acceptable<'_> {
    fn this_update(&self) -> Duration {
        match self {
            Self::Crl(listed) => listed.crl.this_update(),
            Self::Ocsp(_, entry, _) => entry.this_update(),
        }
    }

    fn next_update(&self) -> Option<Duration> {
        match self {
            Self::Crl(listed) => listed.crl.next_update(),
            Self::Ocsp(_, entry, _) => entry.next_update(),
        }
    }

    /// What reading it whole takes of the work limit.
    fn cost(&self) -> usize {
        match self {
            Self::Crl(listed) => listed.cost(),
            Self::Ocsp(answer, ..) => answer.cost(),
        }
    }

    /// What it says of the revocation of `certificate`, whenever that was.
    fn revocation(&self, certificate: &Certificate) -> Option<Revocation> {
        match self {
            Self::Crl(listed) => {
                let entry = listed.crl.entry(certificate.serial_number());
                entry.map(Revocation::from)
            }
            Self::Ocsp(_, entry, _) => match entry.status() {
                OcspStatus::Revoked { time, reason } => Some(Revocation { time, reason }),
                OcspStatus::Good | OcspStatus::Unknown => None,
            },
        }
    }
}

/// When a certificate was revoked and why.
#[derive(Clone, Copy)]
struct Revocation {
    time: Duration,
    reason: Option<RevocationReason>,
}

impl From<CrlEntry> for Revocation {
    fn from(entry: CrlEntry) -> Self {
        Self {
            time: entry.revocation_date(),
            reason: entry.reason(),
        }
    }
}

/// The data that decides for a certificate.
pub(super) struct Used {
    pub(super) data: Data,
    id: Id,
    this_update: Duration,
    next_update: Option<Duration>,
    /// The certificate of who issued it, if it is not valid now.
    issuer_out_of_bounds: Option<Id>,
    /// The OCSP responder that signed it, if it needs a status.
    responder: Option<Responder>,
}

/// The certificate of an OCSP responder and its status.
struct Responder {
    id: Id,
    certificate: Arc<Certificate>,
    status: Rc<Status>,
}

impl Used {
    fn is_fresh(&self, at: Duration) -> bool {
        is_fresh(self.this_update, self.next_update, at)
    }

    /// Adds its dates and those of the data of its responders, for `certificate`, which it decides.
    pub(super) fn add_dates(&self, certificate: Id, dates: &mut Vec<Dates>) {
        dates.push(Dates {
            certificate,
            this_update: self.this_update,
            next_update: self.next_update,
        });
        if let Some(responder) = &self.responder
            && let Some(used) = &responder.status.data
        {
            used.add_dates(responder.id, dates);
        }
    }

    /// Whether nothing is against it at `at`.
    fn passes(&self, at: Duration) -> bool {
        self.is_fresh(at)
            && self.issuer_out_of_bounds.is_none()
            && self.responder.as_ref().is_none_or(|r| r.status.passes(at))
    }
}

/// What the revocation data says of a certificate.
#[derive(Default)]
pub(super) struct Status {
    /// Whether the certificate needs none, and then none is read.
    is_exempt: bool,
    /// `None` if none is acceptable.
    pub(super) data: Option<Used>,
    /// If the certificate was already revoked.
    revoked: Option<Revocation>,
    rejected: Vec<(Id, RevocationDataFault)>,
    /// The certificates of the responders whose answers do not count for want of a status.
    pub(super) unproven: Vec<(Id, Arc<Certificate>)>,
    /// What is weak in the signature of `data`.
    weaknesses: Vec<FindingKind>,
}

impl Status {
    /// Whether it is known not to be revoked by `at`, with nothing against what says so.
    pub(super) fn passes(&self, at: Duration) -> bool {
        self.is_exempt
            || self.data.as_ref().is_some_and(|data| data.passes(at))
                && !self.is_revoked(at)
                && self.weaknesses.is_empty()
    }

    pub(super) fn is_revoked(&self, at: Duration) -> bool {
        self.revoked.is_some_and(|revocation| revocation.time <= at)
    }

    /// Whether some data says whether it was revoked, or it needs none.
    pub(super) fn is_known(&self) -> bool {
        self.is_exempt || self.data.is_some()
    }

    /// The responder whose own status its data needs.
    pub(super) fn responder(&self) -> Option<(Id, &Arc<Certificate>, &Self)> {
        let responder = self.data.as_ref()?.responder.as_ref()?;
        Some((responder.id, &responder.certificate, &responder.status))
    }

    /// The findings at `at` about `certificate`, whose status this is.
    pub(super) fn kinds(&self, certificate: Id, is_ca: bool, at: Duration) -> Vec<FindingKind> {
        let rejected = self.rejected.iter();
        let rejected = rejected.map(|&(data, fault)| FindingKind::RevocationDataRejected {
            certificate,
            data,
            fault,
        });
        let mut kinds: Vec<_> = rejected.collect();
        let is_on_hold =
            |r: Revocation| r.reason == Some(RevocationReason::CertificateHold) && !is_ca;
        if let Some(used) = &self.data {
            // Newer data may lift a hold, but never a revocation.
            let may_change = self.revoked.is_none_or(is_on_hold);
            if may_change && !used.is_fresh(at) {
                kinds.push(FindingKind::RevocationDataNotFresh {
                    certificate,
                    data: used.id,
                    next_update: used.next_update,
                });
            }
            kinds.extend(used.issuer_out_of_bounds.map(|issuer| {
                FindingKind::RevocationIssuerOutsideValidity {
                    certificate,
                    data: used.id,
                    issuer,
                }
            }));
            let responder = used.responder.iter();
            kinds.extend(responder.flat_map(|r| r.status.kinds(r.id, false, at)));
        } else if !self.is_exempt {
            kinds.push(FindingKind::RevocationDataMissing { certificate });
        }
        kinds.extend(self.revoked.map(|revocation| {
            let Revocation { time, reason } = revocation;
            if is_on_hold(revocation) {
                let since = time;
                FindingKind::CertificateOnHold { certificate, since }
            } else {
                FindingKind::CertificateRevoked {
                    certificate,
                    time,
                    reason,
                }
            }
        }));
        kinds.extend_from_slice(&self.weaknesses);
        kinds
    }
}

impl Chains {
    /// The status of `certificate`, which `issuer` issued; nothing is asked of the validity of a
    /// trust anchor.
    pub(super) fn status(
        &self,
        certificate: &Candidate,
        issuer: &Candidate,
        is_anchor: bool,
    ) -> Result<Rc<Status>, FindingKind> {
        let key = (certificate.id, issuer.id, is_anchor);
        if let Some(status) = self.statuses.borrow().get(&key) {
            return Ok(Rc::clone(status));
        }
        self.proving.borrow_mut().start(certificate.id);
        let status = Rc::new(self.find_status(certificate, issuer, is_anchor)?);
        if self.proving.borrow_mut().finish() {
            let mut statuses = self.statuses.borrow_mut();
            statuses.insert(key, Rc::clone(&status));
        }
        Ok(status)
    }

    fn find_status(
        &self,
        certificate: &Candidate,
        issuer: &Candidate,
        is_anchor: bool,
    ) -> Result<Status, FindingKind> {
        let mut status = Status {
            is_exempt: is_exempt(&certificate.certificate),
            ..Status::default()
        };
        if status.is_exempt {
            return Ok(status);
        }
        let mut acceptable = self.acceptable(certificate, issuer, is_anchor, &mut status)?;
        let latest = acceptable.iter().map(Acceptable::this_update).max();
        acceptable.retain(|data| Some(data.this_update()) == latest);
        // Of those as late, the one that is fresh for longer goes first.
        acceptable.sort_by_key(|data| Reverse(fresh_until(data.this_update(), data.next_update())));
        for data in acceptable {
            self.spend(1 + data.cost())?;
            let revocation = data.revocation(&certificate.certificate);
            let revoked = revocation.filter(|revocation| revocation.time <= self.now);
            if status.data.is_none() || revoked.is_some() {
                status.weaknesses = self.weaknesses(&data, &issuer.certificate);
                status.data = Some(self.used(data, issuer, is_anchor));
                status.revoked = revoked;
            }
            if revoked.is_some() {
                break;
            }
        }
        Ok(status)
    }

    /// The data that counts for `certificate`; that which does not is noted in `status`.
    fn acceptable<'c>(
        &'c self,
        certificate: &Candidate,
        issuer: &'c Candidate,
        is_anchor: bool,
        status: &mut Status,
    ) -> Result<Vec<Acceptable<'c>>, FindingKind> {
        let mut acceptable = Vec::new();
        let mut reject = |id, fault| {
            if !status.rejected.contains(&(id, fault)) {
                status.rejected.push((id, fault));
            }
        };
        for listed in self.crls.about(certificate) {
            self.spend(1)?;
            match self.fault(listed, certificate, issuer, is_anchor)? {
                None => acceptable.push(Acceptable::Crl(listed)),
                Some(fault) => reject(listed.id(), fault),
            }
        }
        for answer in self.answers.about(&certificate.certificate) {
            self.spend(1 + answer.cost())?;
            let entries = answer
                .response
                .entries(&certificate.certificate, &issuer.certificate);
            for entry in entries {
                let unproven = &mut status.unproven;
                match self.signer(answer, entry, certificate, issuer, is_anchor, unproven)? {
                    Ok(signer) => acceptable.push(Acceptable::Ocsp(answer, entry, signer)),
                    Err(fault) => reject(answer.id(), fault),
                }
            }
        }
        Ok(acceptable)
    }

    /// `data` as what decides for a certificate of `issuer`.
    fn used(&self, data: Acceptable<'_>, issuer: &Candidate, is_anchor: bool) -> Used {
        let (this_update, next_update) = (data.this_update(), data.next_update());
        let outside = |by: &Candidate| (!valid_at(&by.certificate, self.now)).then_some(by.id);
        let of_ca = if is_anchor { None } else { outside(issuer) };
        let (data, id, issuer_out_of_bounds, responder) = match data {
            Acceptable::Crl(listed) => (
                Data::Crl(Box::new(listed.crl.clone())),
                listed.id(),
                of_ca,
                None,
            ),
            Acceptable::Ocsp(answer, _, signer) => {
                let data = Data::Ocsp(Arc::clone(&answer.response));
                match signer {
                    Signer::Ca => (data, answer.id(), of_ca, None),
                    Signer::Responder { candidate, status } => {
                        let responder = status.map(|status| Responder {
                            id: candidate.id,
                            certificate: Arc::clone(&candidate.certificate),
                            status,
                        });
                        (data, answer.id(), outside(candidate), responder)
                    }
                }
            }
        };
        Used {
            data,
            id,
            this_update,
            next_update,
            issuer_out_of_bounds,
            responder,
        }
    }

    /// Why a CRL does not count for `certificate`, if so.
    fn fault(
        &self,
        listed: &Listed,
        certificate: &Candidate,
        issuer: &Candidate,
        is_anchor: bool,
    ) -> Result<Option<RevocationDataFault>, FindingKind> {
        let crl = &listed.crl;
        let certificate = &*certificate.certificate;
        if let Some(fault) = scope::fault(crl, certificate) {
            return Ok(Some(fault));
        }
        let expired = crl.this_update() > certificate.not_after();
        if expired && !keeps_status(crl, certificate) {
            return Ok(Some(RevocationDataFault::CertificateExpired));
        }
        if !is_anchor && !valid_at(&issuer.certificate, crl.this_update()) {
            return Ok(Some(RevocationDataFault::IssuerValidity));
        }
        if !signs_crls(&issuer.certificate) {
            return Ok(Some(RevocationDataFault::CrlSign));
        }
        if let Some(verified) = listed.verified.borrow().get(&issuer.id) {
            return Ok(verified.err());
        }
        self.spend(VERIFICATION + listed.cost())?;
        let (algorithm, signed) = (crl.signature_algorithm(), crl.signed_part());
        let verified = verify_data(&issuer.certificate, algorithm, signed, crl.signature());
        listed.verified.borrow_mut().insert(issuer.id, verified);
        Ok(verified.err())
    }

    /// What is weak in the signature of `data` and in that of the certificate of its responder.
    fn weaknesses(&self, data: &Acceptable<'_>, issuer: &Certificate) -> Vec<FindingKind> {
        let (id, algorithm, responder) = match data {
            Acceptable::Crl(listed) => (listed.id(), listed.crl.signature_algorithm(), None),
            Acceptable::Ocsp(answer, _, signer) => {
                let responder = match signer {
                    Signer::Ca => None,
                    Signer::Responder { candidate, .. } => Some(&*candidate.certificate),
                };
                let algorithm = answer.response.signature_algorithm();
                (answer.id(), algorithm, responder)
            }
        };
        let material = Material::RevocationDataSignature { data: id };
        // One rades does not compute was not verified.
        let mut weaknesses = scheme_of(algorithm).map_or_else(
            |_| Vec::new(),
            |scheme| judge_signature_by(responder.unwrap_or(issuer), scheme, material, self.now),
        );
        let certified = responder.map(|r| judge_certificate(r, material, self.now));
        for weakness in certified.into_iter().flatten() {
            if !weaknesses.contains(&weakness) {
                weaknesses.push(weakness);
            }
        }
        weaknesses
    }
}

/// Whether `crl` has the status of a certificate that had already expired.
fn keeps_status(crl: &Crl, certificate: &Certificate) -> bool {
    let mut extensions = crl.extensions().iter();
    let since = extensions
        .find(|extension| extension.extn_id == ID_EXPIRED_CERTS_ON_CRL)
        .and_then(|extension| GeneralizedTime::from_der(extension.extn_value.as_bytes()).ok());
    since.is_some_and(|since| certificate.not_after() >= since.to_unix_duration())
}

fn signs_crls(issuer: &Certificate) -> bool {
    let tbs = issuer.inner().tbs_certificate();
    let usage = tbs.get_extension::<KeyUsage>();
    tbs.version() != Version::V3 || matches!(usage, Ok(Some((_, usage))) if usage.crl_sign())
}

/// Whether the key of `issuer` made `signature`, over the `signed` bytes of revocation data.
pub(super) fn verify_data(
    issuer: &Certificate,
    algorithm: &AlgorithmIdentifierOwned,
    signed: &[u8],
    signature: &[u8],
) -> Result<(), RevocationDataFault> {
    let unsupported = |algorithm| RevocationDataFault::UnsupportedAlgorithm { algorithm };
    let scheme = scheme_of(algorithm).map_err(unsupported)?;
    match verify(issuer, scheme, &Digested::new(signed), signature) {
        Verification::Verified => Ok(()),
        Verification::Failed => Err(RevocationDataFault::Signature),
        Verification::Unsupported(algorithm) => Err(unsupported(algorithm)),
    }
}
