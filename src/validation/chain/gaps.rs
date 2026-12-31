//! The certificates about which a chain may lack something.

use std::collections::HashSet;
use std::sync::Arc;

use super::status::Status;
use super::{Candidate, Chains, Id, Pool};
use crate::Certificate;
use crate::validation::{Digested, FindingKind};

/// Those that the findings of a chain are about, with what fetching for them needs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(in crate::validation) struct Gaps {
    /// The ends of the paths of a certificate without a chain, whose issuers nobody gave.
    pub(in crate::validation) ends: Vec<Arc<Certificate>>,
    judged: Vec<Judged>,
}

/// A certificate whose revocation was judged: one of the chain or of an OCSP responder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::validation) struct Judged {
    id: Id,
    pub(in crate::validation) certificate: Arc<Certificate>,
    pub(in crate::validation) issuer: Arc<Certificate>,
    /// Those of the responders whose answers do not count until their own revocation is known.
    pub(in crate::validation) responders: Vec<Arc<Certificate>>,
}

impl Gaps {
    pub(super) fn of_ends(ends: Vec<Arc<Certificate>>) -> Self {
        Self {
            ends,
            judged: Vec::new(),
        }
    }

    /// Adds a certificate of `issuer` with that `status` and the responders that told it.
    pub(super) fn add(&mut self, certificate: &Candidate, issuer: &Candidate, status: &Status) {
        let mut next = Some((certificate.id, &certificate.certificate, status));
        while let Some((id, certificate, status)) = next {
            let unproven = status.unproven.certificates.iter();
            self.judged.push(Judged {
                id,
                certificate: Arc::clone(certificate),
                issuer: Arc::clone(&issuer.certificate),
                responders: unproven.map(|(_, c)| Arc::clone(c)).collect(),
            });
            next = status.responder();
        }
    }

    pub(in crate::validation) fn judged(&self, id: &Id) -> Option<&Judged> {
        self.judged.iter().find(|judged| judged.id == *id)
    }

    /// Whether `issuer` is the CA that issued the certificate `id`.
    pub(in crate::validation) fn is_issuer(&self, issuer: &Id, id: &Id) -> bool {
        let judged = self.judged(id);
        judged.is_some_and(|judged| judged.issuer.sha256() == *issuer)
    }
}

impl Chains {
    /// The ends of every path of `first`, which reaches no trust anchor. A self-signed certificate
    /// is none, as it is among the given ones.
    pub(super) fn ends(
        &self,
        first: &Candidate,
        carried: Option<&Pool>,
    ) -> Result<Vec<Arc<Certificate>>, FindingKind> {
        let mut seen = HashSet::from([first.id]);
        let mut reached = vec![first];
        let mut ends = Vec::new();
        let mut position = 0;
        while let Some(&child) = reached.get(position) {
            position += 1;
            let tbs = Digested::new(child.certificate.tbs().unwrap_or_default());
            let carried = carried.map_or(&[][..], |carried| carried.issuers(child));
            let given = carried.iter().chain(self.material.issuers(child));
            let mut has_issuer = false;
            for issuer in given {
                if self.is_issuer(issuer, child, &tbs)? {
                    has_issuer = true;
                    if seen.insert(issuer.id) {
                        reached.push(issuer);
                    }
                }
            }
            if !has_issuer {
                ends.push(Arc::clone(&child.certificate));
            }
        }
        Ok(ends)
    }
}
