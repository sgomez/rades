//! Chains from a certificate to a trust anchor, by the names and the signatures of the certificates.

mod name;
mod signer;
#[cfg(test)]
mod tests;

use std::borrow::Borrow;
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::ops::Deref;
use std::sync::Arc;

use sha2::{Digest as _, Sha256};

use self::name::NameKey;
use super::algorithm::certificate_scheme;
use super::{Context, Digested, FindingKind, ValidationMaterial, Verification, verify};
use crate::Certificate;
use crate::jades::Reference;

/// What verifying one signature takes of the work limit, apart from the size of the certificates.
const VERIFICATION: usize = 64;
/// The octets of the certificates that take as much as comparing two of them.
const OCTETS: usize = 1024;
/// The work that building the chains of a whole input may take.
const LIMIT: usize = VERIFICATION * if cfg!(test) { 8 } else { 4096 };

/// The certificates from that of a signer or a TSA to a trust anchor, both included.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateChain {
    certificates: Vec<Arc<Certificate>>,
}

impl CertificateChain {
    /// Each certificate before the one of its issuer, the trust anchor last; it is the only one if
    /// the signer's or the TSA's is itself an anchor.
    pub fn certificates(&self) -> impl ExactSizeIterator<Item = &Certificate> {
        self.certificates.iter().map(AsRef::as_ref)
    }
}

/// The SHA-256 of the bytes of a certificate.
type Id = [u8; 32];

/// A certificate with what looking for it needs.
struct Candidate {
    certificate: Arc<Certificate>,
    id: Id,
    issuer: NameKey,
}

impl Candidate {
    fn new(certificate: &Certificate) -> Self {
        Self {
            id: Sha256::digest(certificate.der()).into(),
            issuer: NameKey::of(certificate.inner().tbs_certificate().issuer()),
            certificate: Arc::new(certificate.clone()),
        }
    }

    /// What verifying its signature with the key of `issuer` takes of the work limit.
    fn cost(&self, issuer: &Self) -> usize {
        let octets = self.certificate.der().len() + issuer.certificate.der().len();
        VERIFICATION + octets / OCTETS
    }

    /// Whether the key of `issuer` made its signature, which is over `tbs`.
    fn is_signed_by(&self, issuer: &Self, tbs: &Digested<'_>) -> bool {
        let value = self.certificate.inner().signature().raw_bytes();
        certificate_scheme(&self.certificate).is_ok_and(|scheme| {
            let verification = verify(&issuer.certificate, scheme, tbs, value);
            matches!(verification, Verification::Verified)
        })
    }
}

/// Certificates by their subject, each once.
#[derive(Default)]
pub(crate) struct Pool {
    ids: HashSet<Id>,
    by_subject: HashMap<NameKey, Vec<Candidate>>,
}

impl Pool {
    fn of<'c>(certificates: impl IntoIterator<Item = &'c Certificate>) -> Self {
        let mut pool = Self::default();
        for certificate in certificates {
            let candidate = Candidate::new(certificate);
            if pool.ids.insert(candidate.id) {
                let subject = NameKey::of(certificate.inner().tbs_certificate().subject());
                pool.by_subject.entry(subject).or_default().push(candidate);
            }
        }
        pool
    }

    /// Those whose subject is the issuer of `certificate`.
    fn issuers(&self, certificate: &Candidate) -> &[Candidate] {
        let found = self.by_subject.get(&certificate.issuer);
        found.map_or(&[], Vec::as_slice)
    }

    fn is_empty(&self) -> bool {
        self.ids.is_empty()
    }
}

/// What building the chains of one input shares: the work limit and what was already verified.
pub(crate) struct Chains {
    anchors: Pool,
    /// `None` if those of the signers serve the TSAs too.
    tsa_anchors: Option<Pool>,
    material: Pool,
    /// Filled when a signature first references a certificate it does not carry.
    digests: RefCell<signer::Digests>,
    /// Whether the key of the second certificate made the signature of the first, by their ids.
    verified: RefCell<HashMap<(Id, Id), bool>>,
    left: Cell<usize>,
}

impl Chains {
    pub(crate) fn new(context: &Context<'_>) -> Self {
        let mut chains = Self {
            anchors: Pool::of(context.trust_anchors),
            tsa_anchors: context.tsa_trust_anchors.map(Pool::of),
            material: Pool::default(),
            digests: RefCell::default(),
            verified: RefCell::default(),
            left: Cell::new(LIMIT),
        };
        if chains.has_anchors() {
            let certificates = context.material.map(ValidationMaterial::certificates);
            chains.material = Pool::of(certificates.unwrap_or_default());
        }
        chains
    }

    /// Without any, no certificate can have a chain.
    fn has_anchors(&self) -> bool {
        !self.anchors.is_empty() || self.tsa_anchors.as_ref().is_some_and(|a| !a.is_empty())
    }

    /// The shortest chain of `certificate` to one of `anchors`, through `carried` and the material.
    fn build(
        &self,
        certificate: &Certificate,
        anchors: &Pool,
        carried: Option<&Pool>,
    ) -> Result<CertificateChain, FindingKind> {
        let first = Candidate::new(certificate);
        if anchors.ids.contains(&first.id) {
            let certificates = vec![first.certificate];
            return Ok(CertificateChain { certificates });
        }
        let mut seen = HashSet::from([first.id]);
        // Each with the position of the one it issued, so that those of a same length come together.
        let mut reached = vec![(&first, None)];
        let mut position = 0;
        while let Some(&(child, _)) = reached.get(position) {
            let tbs = Digested::new(child.certificate.tbs().unwrap_or_default());
            for anchor in anchors.issuers(child) {
                if self.is_issuer(anchor, child, &tbs)? {
                    return Ok(chain(&reached, position, anchor));
                }
            }
            let carried = carried.map_or(&[][..], |carried| carried.issuers(child));
            for issuer in carried.iter().chain(self.material.issuers(child)) {
                self.spend(1)?;
                if !seen.contains(&issuer.id) && self.is_issuer(issuer, child, &tbs)? {
                    seen.insert(issuer.id);
                    reached.push((issuer, Some(position)));
                }
            }
            position += 1;
        }
        Err(FindingKind::NoCertificateChainFound)
    }

    /// Whether the key of `issuer` made the signature of `child`, which is over `tbs`.
    fn is_issuer(
        &self,
        issuer: &Candidate,
        child: &Candidate,
        tbs: &Digested<'_>,
    ) -> Result<bool, FindingKind> {
        self.spend(1)?;
        let pair = (child.id, issuer.id);
        if let Some(verified) = self.verified.borrow().get(&pair) {
            return Ok(*verified);
        }
        self.spend(child.cost(issuer))?;
        let verified = child.is_signed_by(issuer, tbs);
        self.verified.borrow_mut().insert(pair, verified);
        Ok(verified)
    }

    /// Takes `work`; once there is not enough left, nothing else is.
    fn spend(&self, work: usize) -> Result<(), FindingKind> {
        let left = self.left.get().checked_sub(work);
        self.left.set(left.unwrap_or_default());
        left.map(drop).ok_or(FindingKind::ChainWorkLimitReached)
    }
}

/// The chain that goes from the first certificate `reached` to the one at `position` and `anchor`.
fn chain(
    reached: &[(&Candidate, Option<usize>)],
    position: usize,
    anchor: &Candidate,
) -> CertificateChain {
    let mut certificates = vec![Arc::clone(&anchor.certificate)];
    let mut next = Some(position);
    while let Some((candidate, issued)) = next.map(|position| reached[position]) {
        certificates.push(Arc::clone(&candidate.certificate));
        next = issued;
    }
    certificates.reverse();
    CertificateChain { certificates }
}

/// A [`Context`] with what validating one input shares.
#[derive(Clone, Copy)]
pub(crate) struct InputContext<'a> {
    context: Context<'a>,
    chains: &'a Chains,
    /// The certificates of the signature or time stamp being validated.
    carried: Option<&'a Pool>,
}

impl<'a> InputContext<'a> {
    pub(crate) fn new(context: &Context<'a>, chains: &'a Chains) -> Self {
        Self {
            context: *context,
            chains,
            carried: None,
        }
    }

    /// The same input with other documents outside it.
    pub(crate) fn with_references<'b>(
        &'b self,
        references: &'b [Reference<'b>],
    ) -> InputContext<'b> {
        let mut inner = self.context.detached_references(references);
        inner.detached_content = None;
        InputContext {
            context: inner,
            ..*self
        }
    }

    /// Those of `certificates`, which are not read if there is no anchor to look for.
    pub(crate) fn pool<C: Borrow<Certificate>>(
        &self,
        certificates: impl FnOnce() -> Vec<C>,
    ) -> Pool {
        if self.chains.has_anchors() {
            Pool::of(certificates().iter().map(Borrow::borrow))
        } else {
            Pool::default()
        }
    }

    /// The same for a signature or a time stamp that carries `certificates`.
    pub(crate) fn carrying<'b>(&'b self, certificates: &'b Pool) -> InputContext<'b> {
        InputContext {
            carried: Some(certificates),
            ..*self
        }
    }

    /// The chain of the certificate of a signer, or the finding that says there is none.
    pub(crate) fn signer_chain(
        &self,
        certificate: Option<&Certificate>,
    ) -> Result<CertificateChain, FindingKind> {
        self.chain(certificate, &self.chains.anchors)
    }

    /// The same of the certificate of a TSA.
    pub(crate) fn tsa_chain(
        &self,
        certificate: Option<&Certificate>,
    ) -> Result<CertificateChain, FindingKind> {
        let anchors = self.chains.tsa_anchors.as_ref();
        self.chain(certificate, anchors.unwrap_or(&self.chains.anchors))
    }

    fn chain(
        &self,
        certificate: Option<&Certificate>,
        anchors: &Pool,
    ) -> Result<CertificateChain, FindingKind> {
        match certificate {
            Some(certificate) if !anchors.is_empty() => {
                self.chains.build(certificate, anchors, self.carried)
            }
            _ => Err(FindingKind::NoCertificateChainFound),
        }
    }
}

impl<'a> Deref for InputContext<'a> {
    type Target = Context<'a>;

    fn deref(&self) -> &Self::Target {
        &self.context
    }
}
