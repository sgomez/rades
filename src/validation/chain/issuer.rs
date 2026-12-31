//! The certificates that one CA has for the same key, any of which may have issued another.

use std::rc::Rc;

use super::{Candidate, Chains, Id, Pool};
use crate::validation::FindingKind;

/// Where the certificates of a path come from, apart from the material.
#[derive(Clone, Copy)]
pub(super) struct Given<'c> {
    pub(super) anchors: &'c Pool,
    pub(super) carried: Option<&'c Pool>,
}

/// The certificate of the CA that issued another in a path.
pub(super) struct Issuer<'c> {
    pub(super) candidate: &'c Candidate,
    pub(super) is_anchor: bool,
    /// Every one of its name and key, and whether each is a trust anchor.
    renewals: Rc<[(&'c Candidate, bool)]>,
}

/// What tells apart two of them, and the certificates of the CA that were given.
pub(super) type IssuerKey = (Id, bool, Vec<(Id, bool)>);

impl Issuer<'_> {
    pub(super) fn key(&self) -> IssuerKey {
        let renewals = self.renewals.iter().map(|(other, is)| (other.id, *is));
        (self.candidate.id, self.is_anchor, renewals.collect())
    }

    /// The same CA with each of its other certificates.
    pub(super) fn others(&self) -> impl Iterator<Item = Self> {
        let own = (self.candidate.id, self.is_anchor);
        let others = self.renewals.iter();
        let others = others.filter(move |(other, is_anchor)| (other.id, *is_anchor) != own);
        others.map(|&(candidate, is_anchor)| Self {
            candidate,
            is_anchor,
            renewals: Rc::clone(&self.renewals),
        })
    }
}

impl Chains {
    pub(super) fn issuer<'c>(
        &'c self,
        candidate: &'c Candidate,
        is_anchor: bool,
        given: Given<'c>,
    ) -> Result<Issuer<'c>, FindingKind> {
        let subject = &candidate.subject;
        let anchors = given.anchors.of_subject(subject);
        let carried = given.carried.map_or(&[][..], |c| c.of_subject(subject));
        let material = self.material.of_subject(subject);
        self.spend(anchors.len() + carried.len() + material.len())?;
        let of_anchors = anchors.iter().map(|anchor| (anchor, true));
        let rest = carried.iter().chain(material).map(|other| (other, false));
        let mut renewals: Vec<(&Candidate, bool)> = Vec::new();
        for (other, is_anchor) in of_anchors.chain(rest) {
            let is_new = renewals.iter().all(|(seen, _)| seen.id != other.id);
            if other.has_key_of(candidate) && is_new {
                renewals.push((other, is_anchor));
            }
        }
        Ok(Issuer {
            candidate,
            is_anchor,
            renewals: renewals.into(),
        })
    }
}
