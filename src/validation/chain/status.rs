//! What the revocation data says of a certificate, and whether that is enough.

use std::cmp::Ordering;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use super::Id;
use super::freshness::is_fresh;
use super::result::{Data, Dates};
use crate::crl::CrlEntry;
use crate::validation::{Constraints, FindingKind, RevocationDataFault, Terms};
use crate::{Certificate, RevocationReason};

/// Whose status it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Role {
    /// Of a signer or a TSA, the only ones that a maximum age of the caller is for.
    Signer,
    Ca,
    Responder,
}

impl Role {
    /// That of the certificate at `position` of a path.
    pub(super) fn at(position: usize) -> Self {
        if position == 0 {
            Self::Signer
        } else {
            Self::Ca
        }
    }

    pub(super) fn maximum_age(self, constraints: &Constraints) -> Option<Duration> {
        constraints.maximum_age().filter(|_| self == Self::Signer)
    }
}

/// When a certificate was revoked and why.
#[derive(Clone, Copy)]
pub(super) struct Revocation {
    pub(super) time: Duration,
    pub(super) reason: Option<RevocationReason>,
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
    pub(super) id: Id,
    pub(super) this_update: Duration,
    pub(super) next_update: Option<Duration>,
    /// The certificate of who issued it, if it is not valid now.
    pub(super) issuer_out_of_bounds: Option<Id>,
    /// The OCSP responder that signed it, if it needs a status.
    pub(super) responder: Option<Responder>,
}

/// The certificate of an OCSP responder and its status.
pub(super) struct Responder {
    pub(super) id: Id,
    pub(super) certificate: Arc<Certificate>,
    pub(super) status: Rc<Status>,
}

impl Used {
    fn dates(&self, certificate: Id, role: Role) -> Dates {
        Dates {
            certificate,
            role,
            this_update: self.this_update,
            next_update: self.next_update,
        }
    }

    /// Adds its dates and those of the data of its responders, for `certificate`, which it decides.
    pub(super) fn add_dates(&self, certificate: Id, role: Role, dates: &mut Vec<Dates>) {
        dates.push(self.dates(certificate, role));
        let responder = self.responder.as_ref();
        if let Some((id, used)) = responder.and_then(|r| Some((r.id, r.status.data.as_ref()?))) {
            used.add_dates(id, Role::Responder, dates);
        }
    }

    fn is_fresh(&self, role: Role, terms: &Terms) -> bool {
        let maximum = role.maximum_age(&terms.constraints);
        is_fresh(self.this_update, self.next_update, maximum, terms.at)
    }

    /// Whether nothing is against it.
    fn passes(&self, role: Role, terms: &Terms) -> bool {
        let responder = self.responder.as_ref();
        (self.is_fresh(role, terms) || !terms.constraints.requires_revocation_data())
            && self.issuer_out_of_bounds.is_none()
            && responder.is_none_or(|r| r.status.passes(Role::Responder, terms))
    }
}

/// What is weak in a signature on a certificate or on revocation data.
#[derive(Default)]
pub(super) struct Weaknesses {
    pub(super) kinds: Vec<FindingKind>,
    /// When they are judged.
    pub(super) at: Duration,
}

impl Weaknesses {
    /// Whether `constraints` forgive less than all of them.
    pub(super) fn count(&self, constraints: &Constraints) -> bool {
        let mut kinds = self.kinds.iter();
        kinds.any(|kind| constraints.is_weak(kind, self.at))
    }
}

/// The OCSP responders whose own status is not known.
#[derive(Default)]
pub(super) struct Unproven {
    /// The certificates of those whose answers do not count for it.
    pub(super) certificates: Vec<(Id, Arc<Certificate>)>,
    /// Whether the answer being read counts all the same.
    pub(super) counts: bool,
}

/// What the revocation data says of a certificate.
#[derive(Default)]
pub(super) struct Status {
    /// Whether the certificate needs none, and then none is read.
    pub(super) is_exempt: bool,
    /// `None` if none is acceptable.
    pub(super) data: Option<Used>,
    /// If the certificate was already revoked.
    pub(super) revoked: Option<Revocation>,
    pub(super) rejected: Vec<(Id, RevocationDataFault)>,
    pub(super) unproven: Unproven,
    /// What is weak in the signature of `data`.
    pub(super) weaknesses: Weaknesses,
}

impl Status {
    /// Whether it is known not to be revoked by the time of `terms`, or that need not be known, with
    /// nothing against what says so.
    pub(super) fn passes(&self, role: Role, terms: &Terms) -> bool {
        self.is_exempt
            || self
                .data
                .as_ref()
                .map_or(!terms.constraints.requires_revocation_data(), |data| {
                    data.passes(role, terms)
                })
                && !self.is_revoked(terms.at)
                && !self.weaknesses.count(&terms.constraints)
    }

    /// The same, with nothing that relaxed constraints have to forgive.
    pub(super) fn is_clean(&self, role: Role, terms: &Terms) -> bool {
        self.passes(role, terms) && self.passes(role, &terms.strict())
    }

    pub(super) fn is_revoked(&self, at: Duration) -> bool {
        self.revoked.is_some_and(|revocation| revocation.time <= at)
    }

    /// Takes from `other`, the status of the same certificate, that it was revoked, if it is not
    /// older than what is known here.
    pub(super) fn count_revocation(&mut self, other: Self) {
        let updated = |status: &Self| status.data.as_ref().map(|used| used.this_update);
        let is_newer = match updated(&other).cmp(&updated(self)) {
            Ordering::Less => false,
            Ordering::Equal => self.revoked.is_none(),
            Ordering::Greater => true,
        };
        if other.revoked.is_some() && is_newer {
            let used = other.data.as_ref().map(|used| used.id);
            self.rejected.retain(|(id, _)| Some(*id) != used);
            self.data = other.data;
            self.revoked = other.revoked;
            self.weaknesses = other.weaknesses;
        }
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

    /// The findings by `terms` about `certificate`, whose status this is, with those that they forgive.
    pub(super) fn kinds(&self, certificate: Id, role: Role, terms: &Terms) -> Vec<FindingKind> {
        let strict = terms.strict();
        let rejected = self.rejected.iter();
        let rejected = rejected.map(|&(data, fault)| FindingKind::RevocationDataRejected {
            certificate,
            data,
            fault,
        });
        let mut kinds: Vec<_> = rejected.collect();
        let is_on_hold =
            |r: Revocation| r.reason == Some(RevocationReason::CertificateHold) && role != Role::Ca;
        if let Some(used) = &self.data {
            // Newer data may lift a hold, but never a revocation.
            let may_change = self.revoked.is_none_or(is_on_hold);
            let is_fresh = used.is_fresh(role, terms) && used.is_fresh(role, &strict);
            if may_change && !is_fresh {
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
            kinds.extend(responder.flat_map(|r| r.status.kinds(r.id, Role::Responder, terms)));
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
        kinds.extend_from_slice(&self.weaknesses.kinds);
        kinds
    }
}
