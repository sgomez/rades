//! The status of the certificates of a chain, from the CRLs of the material (RFC 5280, section 6.3).
//!
//! Only the key that issued a certificate signs a CRL that counts for it, so no certificate proves
//! its own status, nor needs one more chain.

use std::cell::{OnceCell, RefCell};
use std::cmp::Reverse;
use std::collections::HashMap;
use std::rc::Rc;
use std::time::Duration;

use der::Decode;
use der::asn1::{GeneralizedTime, ObjectIdentifier};
use x509_cert::Version;
use x509_cert::ext::pkix::KeyUsage;

use super::freshness::{fresh_until, is_fresh};
use super::name::NameKey;
use super::path::is_exempt;
use super::{Candidate, Chains, Id, VERIFICATION, scope};
use crate::crl::CrlEntry;
use crate::validation::acceptance::valid_at;
use crate::validation::algorithm::scheme_of;
use crate::validation::end_dates::judge_signature_by;
use crate::validation::{
    Digested, FindingKind, Material, RevocationDataFault, Verification, verify,
};
use crate::{Certificate, Crl, RevocationReason};

pub(super) const ID_EXPIRED_CERTS_ON_CRL: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.5.29.60");
/// The octets of a CRL that take as much of the work limit as comparing two certificates.
const OCTETS: usize = 8192;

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

/// The CRL that decides for a certificate.
pub(super) struct Used {
    pub(super) crl: Crl,
    id: Id,
    /// That of its issuer, if it is not valid now.
    issuer_out_of_bounds: Option<Id>,
}

impl Used {
    fn is_fresh(&self, at: Duration) -> bool {
        is_fresh(self.crl.this_update(), self.crl.next_update(), at)
    }
}

/// What the CRLs say of a certificate.
#[derive(Default)]
pub(super) struct Status {
    /// Whether the certificate needs none, and then none is read.
    is_exempt: bool,
    /// `None` if none is acceptable.
    pub(super) data: Option<Used>,
    /// Its entry, if the certificate was already revoked.
    revoked: Option<CrlEntry>,
    rejected: Vec<(Id, RevocationDataFault)>,
    /// What is weak in the signature of `data`.
    weaknesses: Vec<FindingKind>,
}

impl Status {
    /// Whether it is known not to be revoked by `at`, with nothing against what says so.
    pub(super) fn passes(&self, at: Duration) -> bool {
        let is_known = |data: &Used| data.is_fresh(at) && data.issuer_out_of_bounds.is_none();
        self.is_exempt
            || self.data.as_ref().is_some_and(is_known)
                && !self.is_revoked(at)
                && self.weaknesses.is_empty()
    }

    pub(super) fn is_revoked(&self, at: Duration) -> bool {
        self.revoked
            .is_some_and(|entry| entry.revocation_date() <= at)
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
            |entry: CrlEntry| entry.reason() == Some(RevocationReason::CertificateHold) && !is_ca;
        if let Some(used) = &self.data {
            // Newer data may lift a hold, but never a revocation.
            let may_change = self.revoked.is_none_or(is_on_hold);
            if may_change && !used.is_fresh(at) {
                kinds.push(FindingKind::RevocationDataNotFresh {
                    certificate,
                    data: used.id,
                    next_update: used.crl.next_update(),
                });
            }
            kinds.extend(used.issuer_out_of_bounds.map(|issuer| {
                FindingKind::RevocationIssuerOutsideValidity {
                    certificate,
                    data: used.id,
                    issuer,
                }
            }));
        } else if !self.is_exempt {
            kinds.push(FindingKind::RevocationDataMissing { certificate });
        }
        kinds.extend(self.revoked.map(|entry| {
            let (time, reason) = (entry.revocation_date(), entry.reason());
            if is_on_hold(entry) {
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
        let mut status = Status {
            is_exempt: is_exempt(&certificate.certificate),
            ..Status::default()
        };
        let mut acceptable = Vec::new();
        let about = (!status.is_exempt).then(|| self.crls.about(certificate));
        for listed in about.into_iter().flatten() {
            self.spend(1)?;
            match self.fault(listed, certificate, issuer, is_anchor)? {
                None => acceptable.push(listed),
                Some(fault) => {
                    let rejected = (listed.id(), fault);
                    if !status.rejected.contains(&rejected) {
                        status.rejected.push(rejected);
                    }
                }
            }
        }
        let latest = acceptable.iter().map(|listed| listed.crl.this_update());
        let latest = latest.max();
        acceptable.retain(|listed| Some(listed.crl.this_update()) == latest);
        // Of those as late, the one that is fresh for longer goes first.
        acceptable.sort_by_key(|Listed { crl, .. }| {
            Reverse(fresh_until(crl.this_update(), crl.next_update()))
        });
        let is_out_of_bounds = !is_anchor && !valid_at(&issuer.certificate, self.now);
        for listed in acceptable {
            self.spend(1 + listed.cost())?;
            let entry = listed.crl.entry(certificate.certificate.serial_number());
            let revoked = entry.filter(|entry| entry.revocation_date() <= self.now);
            if status.data.is_none() || revoked.is_some() {
                status.data = Some(Used {
                    crl: listed.crl.clone(),
                    id: listed.id(),
                    issuer_out_of_bounds: is_out_of_bounds.then_some(issuer.id),
                });
                status.weaknesses = self.weaknesses(listed, &issuer.certificate);
                status.revoked = revoked;
            }
            if revoked.is_some() {
                break;
            }
        }
        let status = Rc::new(status);
        let mut statuses = self.statuses.borrow_mut();
        statuses.insert(key, Rc::clone(&status));
        Ok(status)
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
        let verified = verify_crl(crl, &issuer.certificate);
        listed.verified.borrow_mut().insert(issuer.id, verified);
        Ok(verified.err())
    }

    fn weaknesses(&self, listed: &Listed, issuer: &Certificate) -> Vec<FindingKind> {
        let data = listed.id();
        let material = Material::RevocationDataSignature { data };
        let scheme = scheme_of(listed.crl.signature_algorithm());
        // One rades does not compute was not verified.
        scheme.map_or_else(
            |_| Vec::new(),
            |scheme| judge_signature_by(issuer, scheme, material, self.now),
        )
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

fn verify_crl(crl: &Crl, issuer: &Certificate) -> Result<(), RevocationDataFault> {
    let unsupported = |algorithm| RevocationDataFault::UnsupportedAlgorithm { algorithm };
    let scheme = scheme_of(crl.signature_algorithm()).map_err(unsupported)?;
    let tbs = Digested::new(crl.signed_part());
    match verify(issuer, scheme, &tbs, crl.signature()) {
        Verification::Verified => Ok(()),
        Verification::Failed => Err(RevocationDataFault::Signature),
        Verification::Unsupported(algorithm) => Err(unsupported(algorithm)),
    }
}
