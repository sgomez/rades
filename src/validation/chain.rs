//! Chains from a certificate to a trust anchor: how they are found and which one is chosen.

mod extension;
mod freshness;
mod gaps;
mod name;
mod names;
mod ocsp;
mod path;
mod policies;
mod result;
mod revocation;
mod scope;
mod signer;
#[cfg(test)]
mod tests;
mod together;

use std::borrow::Borrow;
use std::cell::{Cell, OnceCell, RefCell};
use std::collections::{HashMap, HashSet};
use std::ops::Deref;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

pub(super) use self::gaps::Gaps;
use self::name::NameKey;
use self::names::{NameConstraints, Names};
use self::ocsp::{Answers, Proving};
use self::path::Authority;
use self::policies::Policies;
pub(crate) use self::result::JudgedChain;
pub use self::result::{CertificateChain, RevocationData};
use self::revocation::{Crls, Status};
use super::algorithm::certificate_scheme;
use super::{
    Context, Digested, FindingKind, Material, PathRule, ValidationMaterial, Verification,
    judge_certificate, verify,
};
use crate::Certificate;
use crate::jades::Reference;

/// What verifying one signature takes of the work limit, apart from the size of the certificates.
const VERIFICATION: usize = 64;
/// The octets of the certificates that take as much as comparing two of them.
const OCTETS: usize = 1024;
/// The work that building the chains of a whole input may take.
const LIMIT: usize = VERIFICATION * if cfg!(test) { 8 } else { 4096 };

/// The SHA-256 of the bytes of a certificate.
type Id = [u8; 32];

/// A certificate with what looking for it needs.
struct Candidate {
    certificate: Arc<Certificate>,
    id: Id,
    issuer: NameKey,
    subject: NameKey,
    is_self_issued: bool,
    authority: OnceCell<Authority>,
    names: OnceCell<Result<Names, PathRule>>,
    name_constraints: OnceCell<Result<Option<NameConstraints>, PathRule>>,
    policies: OnceCell<Policies>,
}

impl Candidate {
    fn new(certificate: &Certificate) -> Self {
        let tbs = certificate.inner().tbs_certificate();
        let [issuer, subject] = [tbs.issuer(), tbs.subject()].map(NameKey::of);
        Self {
            id: certificate.sha256(),
            is_self_issued: issuer == subject,
            issuer,
            subject,
            certificate: Arc::new(certificate.clone()),
            authority: OnceCell::new(),
            names: OnceCell::new(),
            name_constraints: OnceCell::new(),
            policies: OnceCell::new(),
        }
    }

    fn names(&self) -> &Result<Names, PathRule> {
        self.names.get_or_init(|| Names::of(&self.certificate))
    }

    fn read_name_constraints(&self) -> &Result<Option<NameConstraints>, PathRule> {
        let read = || NameConstraints::of(&self.certificate);
        self.name_constraints.get_or_init(read)
    }

    fn name_constraints(&self) -> Option<&NameConstraints> {
        self.read_name_constraints().as_ref().ok()?.as_ref()
    }

    fn policies(&self) -> &Policies {
        self.policies
            .get_or_init(|| Policies::of(&self.certificate))
    }

    /// The rules broken by its extensions about names and policies that cannot be read.
    fn malformed(&self) -> impl Iterator<Item = PathRule> {
        let constraints = self.read_name_constraints().as_ref().err();
        constraints
            .into_iter()
            .chain(&self.policies().faults)
            .copied()
    }

    /// What it is worth as that of a CA at `at`, which is the same for a whole input.
    fn authority(&self, at: Duration) -> &Authority {
        self.authority.get_or_init(|| Authority::of(self, at))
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
                let subject = candidate.subject.clone();
                pool.by_subject.entry(subject).or_default().push(candidate);
            }
        }
        pool
    }

    /// Those whose subject is the issuer of `certificate`.
    fn issuers(&self, certificate: &Candidate) -> &[Candidate] {
        self.of_subject(&certificate.issuer)
    }

    fn of_subject(&self, subject: &NameKey) -> &[Candidate] {
        self.by_subject.get(subject).map_or(&[], Vec::as_slice)
    }

    fn is_empty(&self) -> bool {
        self.ids.is_empty()
    }
}

/// Which paths a search goes through.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Accepts {
    /// Those that say whether there is a chain: one to each certificate.
    Any,
    /// Every one whose CAs break no rule.
    Valid,
    /// Of these, those with no weak algorithm on a CA nor one known to be revoked by this time.
    Sound(Duration),
    /// Of these, those of which every certificate is known not to be revoked by this time.
    Passing(Duration),
}

/// A certificate at the end of a path from that of the signer or the TSA.
#[derive(Clone, Copy)]
struct Reached<'c> {
    candidate: &'c Candidate,
    /// The position of the one before it.
    issued: Option<usize>,
    length: usize,
    /// How many CAs of the path count for the length of those above.
    count: usize,
}

impl<'c> Reached<'c> {
    fn first(candidate: &'c Candidate) -> Self {
        Self {
            candidate,
            issued: None,
            length: 1,
            count: 0,
        }
    }
}

/// The path to the one at `position`, from its end.
fn path_to<'c>(reached: &[Reached<'c>], position: usize) -> impl Iterator<Item = &'c Candidate> {
    let mut next = Some(position);
    std::iter::from_fn(move || {
        let end = reached[next?];
        next = end.issued;
        Some(end.candidate)
    })
}

/// What building the chains of one input shares: the work limit and what was already verified.
pub(crate) struct Chains {
    anchors: Pool,
    /// `None` if those of the signers serve the TSAs too.
    tsa_anchors: Option<Pool>,
    material: Pool,
    crls: Crls,
    answers: Answers,
    proving: RefCell<Proving>,
    /// The status of the first certificate by the second, and whether that is a trust anchor.
    statuses: RefCell<HashMap<(Id, Id, bool), Rc<Status>>>,
    /// Filled when a signature first references a certificate it does not carry.
    digests: RefCell<signer::Digests>,
    /// Whether the key of the second certificate made the signature of the first, by their ids.
    verified: RefCell<HashMap<(Id, Id), bool>>,
    left: Cell<usize>,
    now: Duration,
}

impl Chains {
    pub(crate) fn new(context: &Context<'_>) -> Self {
        let mut chains = Self {
            anchors: Pool::of(context.trust_anchors),
            tsa_anchors: context.tsa_trust_anchors.map(Pool::of),
            material: Pool::default(),
            crls: Crls::default(),
            answers: Answers::default(),
            proving: RefCell::default(),
            statuses: RefCell::default(),
            digests: RefCell::default(),
            verified: RefCell::default(),
            left: Cell::new(LIMIT),
            now: context.now(),
        };
        if chains.has_anchors() {
            let certificates = context.material.map(ValidationMaterial::certificates);
            chains.material = Pool::of(certificates.unwrap_or_default());
            chains.crls = Crls::of(context.material.map_or(&[], ValidationMaterial::crls));
            let responses = context.material.map(ValidationMaterial::ocsp_responses);
            chains.answers = Answers::of(responses.unwrap_or_default());
        }
        chains
    }

    /// Without any, no certificate can have a chain.
    fn has_anchors(&self) -> bool {
        !self.anchors.is_empty() || self.tsa_anchors.as_ref().is_some_and(|a| !a.is_empty())
    }

    /// The chain of `certificate` to one of `anchors`, through `carried` and the material, for a
    /// signature that existed at `at`.
    fn build(
        &self,
        certificate: &Certificate,
        anchors: &Pool,
        carried: Option<&Pool>,
        at: Duration,
    ) -> Result<JudgedChain, FindingKind> {
        let first = Candidate::new(certificate);
        if anchors.ids.contains(&first.id) {
            return self.judge(&[&first]);
        }
        let search = |accepts| self.search(&first, anchors, carried, accepts);
        let Some(shortest) = search(Accepts::Any)? else {
            // Past the work limit, nothing more would help.
            return Ok(JudgedChain::none(
                self.ends(&first, carried).unwrap_or_default(),
            ));
        };
        if self.is_sound(&shortest)? && self.is_unrevoked(&shortest, at)? {
            return self.judge(&shortest);
        }
        // Only now, since these may try every path there is.
        for accepts in [Accepts::Passing(at), Accepts::Sound(at), Accepts::Valid] {
            if let Some(better) = search(accepts)? {
                return self.judge(&better);
            }
        }
        self.judge(&shortest)
    }

    /// Whether every certificate of `path` is known not to be revoked by `at`.
    fn is_unrevoked(&self, path: &[&Candidate], at: Duration) -> Result<bool, FindingKind> {
        for status in self.statuses_of(path) {
            if !status?.passes(at) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// The status of each certificate of `path` but the trust anchor.
    fn statuses_of(
        &self,
        path: &[&Candidate],
    ) -> impl Iterator<Item = Result<Rc<Status>, FindingKind>> {
        let pairs = path.windows(2).enumerate();
        pairs.map(|(at, pair)| self.status(pair[0], pair[1], at + 2 == path.len()))
    }

    /// Whether nothing is wrong above the certificate of the signer or the TSA, which is in every path.
    fn is_sound(&self, path: &[&Candidate]) -> Result<bool, FindingKind> {
        let mut below = 0;
        let are_sound = path[1..path.len() - 1].iter().all(|ca| {
            let authority = ca.authority(self.now);
            let sound = authority.weaknesses.is_empty() && authority.is_valid(below);
            below = authority.count(below);
            sound
        });
        Ok(are_sound && self.broken_together(path)?.is_empty())
    }

    fn judge(&self, path: &[&Candidate]) -> Result<JudgedChain, FindingKind> {
        let mut kinds = path::judge(path, self.now);
        kinds.extend(self.broken_together(path)?);
        let mut revocation_data = Vec::new();
        let mut dates = Vec::new();
        let mut gaps = Gaps::default();
        for (at, status) in self.statuses_of(path).enumerate() {
            let status = status?;
            gaps.add(path[at], path[at + 1], &status);
            kinds.extend(status.kinds(path[at].id, at > 0, self.now));
            revocation_data.push(status.data.as_ref().map(|used| used.data.clone()));
            if let Some(used) = &status.data {
                used.add_dates(path[at].id, &mut dates);
            }
        }
        revocation_data.push(None);
        let certificates = path.iter().map(|c| Arc::clone(&c.certificate)).collect();
        let chain = CertificateChain {
            certificates,
            revocation_data,
            dates,
        };
        Ok(JudgedChain {
            chain: Some(chain),
            kinds,
            gaps,
        })
    }

    /// The shortest chain of `first` among those that `accepts` says.
    fn search<'c>(
        &'c self,
        first: &'c Candidate,
        anchors: &'c Pool,
        carried: Option<&'c Pool>,
        accepts: Accepts,
    ) -> Result<Option<Vec<&'c Candidate>>, FindingKind> {
        let mut seen = HashSet::from([first.id]);
        // In order of length.
        let mut reached = vec![Reached::first(first)];
        let mut position = 0;
        while let Some(&child) = reached.get(position) {
            let tbs = Digested::new(child.candidate.certificate.tbs().unwrap_or_default());
            for anchor in anchors.issuers(child.candidate) {
                if self.is_issuer(anchor, child.candidate, &tbs)?
                    && self.allows(accepts, &child, anchor, true)?
                {
                    let mut path: Vec<_> = path_to(&reached, position).collect();
                    path.reverse();
                    path.push(anchor);
                    return Ok(Some(path));
                }
            }
            let carried = carried.map_or(&[][..], |carried| carried.issuers(child.candidate));
            for issuer in carried.iter().chain(self.material.issuers(child.candidate)) {
                // Going back over a path costs too.
                self.spend(1 + child.length / VERIFICATION)?;
                let is_new = match accepts {
                    Accepts::Any => !seen.contains(&issuer.id),
                    Accepts::Valid | Accepts::Sound(_) | Accepts::Passing(_) => {
                        let authority = issuer.authority(self.now);
                        authority.is_valid(child.count)
                            && (accepts == Accepts::Valid || authority.weaknesses.is_empty())
                            && path_to(&reached, position).all(|other| other.id != issuer.id)
                    }
                };
                if is_new
                    && self.is_issuer(issuer, child.candidate, &tbs)?
                    && (accepts == Accepts::Any || {
                        let mut path: Vec<_> = path_to(&reached, position).collect();
                        path.reverse();
                        path.push(issuer);
                        self.can_end(&path)?
                    })
                    && self.allows(accepts, &child, issuer, false)?
                {
                    seen.insert(issuer.id);
                    reached.push(Reached {
                        candidate: issuer,
                        issued: Some(position),
                        length: child.length + 1,
                        count: issuer.authority(self.now).count(child.count),
                    });
                }
            }
            position += 1;
        }
        Ok(None)
    }

    /// Whether the status of `child` by `issuer` is one that `accepts` goes through.
    fn allows(
        &self,
        accepts: Accepts,
        child: &Reached<'_>,
        issuer: &Candidate,
        is_anchor: bool,
    ) -> Result<bool, FindingKind> {
        let status = || self.status(child.candidate, issuer, is_anchor);
        Ok(match accepts {
            Accepts::Any | Accepts::Valid => true,
            // That of the signer or the TSA is the same in every path.
            Accepts::Sound(at) => child.issued.is_none() || !status()?.is_revoked(at),
            Accepts::Passing(at) => status()?.passes(at),
        })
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

    /// The chain of the certificate of a signer.
    pub(crate) fn signer_chain(&self, certificate: Option<&Certificate>) -> JudgedChain {
        self.signer_chain_at(certificate, self.now())
    }

    /// The same for a signature that existed at `at`.
    pub(super) fn signer_chain_at(
        &self,
        certificate: Option<&Certificate>,
        at: Duration,
    ) -> JudgedChain {
        self.chain(certificate, &self.chains.anchors, at)
    }

    /// The same of the certificate of a TSA.
    pub(crate) fn tsa_chain(&self, certificate: Option<&Certificate>) -> JudgedChain {
        let anchors = self.chains.tsa_anchors.as_ref();
        let anchors = anchors.unwrap_or(&self.chains.anchors);
        self.chain(certificate, anchors, self.now())
    }

    fn chain(
        &self,
        certificate: Option<&Certificate>,
        anchors: &Pool,
        at: Duration,
    ) -> JudgedChain {
        let built = match certificate {
            Some(certificate) if !anchors.is_empty() => {
                self.chains.build(certificate, anchors, self.carried, at)
            }
            _ => Err(FindingKind::NoCertificateChainFound),
        };
        let mut judged = built.unwrap_or_else(|kind| JudgedChain {
            chain: None,
            kinds: vec![kind],
            gaps: Gaps::default(),
        });
        if let Some(certificate) = certificate.filter(|c| !anchors.ids.contains(&c.sha256())) {
            let material = Material::SigningCertificateSignature;
            let weak = judge_certificate(certificate, material, self.now());
            judged.kinds.splice(..0, weak);
        }
        judged
    }
}

impl<'a> Deref for InputContext<'a> {
    type Target = Context<'a>;

    fn deref(&self) -> &Self::Target {
        &self.context
    }
}
