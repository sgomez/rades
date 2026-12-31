//! The certificates that one CA has for the same key, any of which may have issued another.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use sha2::{Digest as _, Sha256};

use super::{Candidate, Chains, Id, NameKey, Pool};
use crate::validation::FindingKind;

type NameAndKey<'c> = (&'c NameKey, &'c [u8]);

/// Where the certificates of a path come from, apart from the material.
pub(super) struct Given<'c> {
    pub(super) anchors: &'c Pool,
    pub(super) carried: Option<&'c Pool>,
    /// Those already looked for, by their name and key.
    renewals: RefCell<HashMap<NameAndKey<'c>, Rc<Renewals<'c>>>>,
}

impl<'c> Given<'c> {
    pub(super) fn new(anchors: &'c Pool, carried: Option<&'c Pool>) -> Self {
        Self {
            anchors,
            carried,
            renewals: RefCell::default(),
        }
    }
}

/// The certificates of one name and key.
struct Renewals<'c> {
    /// Each once, and whether it is a trust anchor.
    certificates: Vec<(&'c Candidate, bool)>,
    /// The SHA-256 of what is in `certificates`.
    id: Id,
}

/// The certificate of the CA that issued another in a path.
pub(super) struct Issuer<'c> {
    pub(super) candidate: &'c Candidate,
    pub(super) is_anchor: bool,
    renewals: Rc<Renewals<'c>>,
}

/// What tells apart two of them, and the certificates of the CA that were given.
pub(super) type IssuerKey = (Id, bool, Id);

impl Issuer<'_> {
    pub(super) fn key(&self) -> IssuerKey {
        (self.candidate.id, self.is_anchor, self.renewals.id)
    }

    /// The same CA with each of its other certificates.
    pub(super) fn others(&self) -> impl Iterator<Item = Self> {
        let own = (self.candidate.id, self.is_anchor);
        let others = self.renewals.certificates.iter();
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
        given: &Given<'c>,
    ) -> Result<Issuer<'c>, FindingKind> {
        let key = (&candidate.subject, candidate.key());
        let known = given.renewals.borrow().get(&key).map(Rc::clone);
        let renewals = if let Some(known) = known {
            known
        } else {
            let found = Rc::new(self.renewals(candidate, given)?);
            given.renewals.borrow_mut().insert(key, Rc::clone(&found));
            found
        };
        Ok(Issuer {
            candidate,
            is_anchor,
            renewals,
        })
    }

    /// Every certificate with the name and key of `candidate`.
    fn renewals<'c>(
        &'c self,
        candidate: &Candidate,
        given: &Given<'c>,
    ) -> Result<Renewals<'c>, FindingKind> {
        let subject = &candidate.subject;
        let anchors = given.anchors.of_subject(subject);
        let carried = given.carried.map_or(&[][..], |c| c.of_subject(subject));
        let material = self.material.of_subject(subject);
        self.spend(anchors.len() + carried.len() + material.len())?;
        let of_anchors = anchors.iter().map(|anchor| (anchor, true));
        let rest = carried.iter().chain(material).map(|other| (other, false));
        let mut seen = HashSet::new();
        let mut certificates = Vec::new();
        let mut hash = Sha256::new();
        for (other, is_anchor) in of_anchors.chain(rest) {
            if other.key() == candidate.key() && seen.insert(other.id) {
                hash.update(other.id);
                hash.update([u8::from(is_anchor)]);
                certificates.push((other, is_anchor));
            }
        }
        Ok(Renewals {
            certificates,
            id: hash.finalize().into(),
        })
    }
}
