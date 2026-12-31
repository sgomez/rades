//! The rules that a path breaks because of what a certificate above another says of it.

use super::{Candidate, Chains, names, path, policies};
use crate::validation::{FindingKind, PathRule};

impl Chains {
    /// The faults of the certificates of `path` because of those above them, except the anchor.
    pub(super) fn broken_together(
        &self,
        path: &[&Candidate],
    ) -> Result<Vec<FindingKind>, FindingKind> {
        let path = &path[..path.len() - 1];
        let mut faults = Vec::new();
        for (position, certificate) in path.iter().enumerate() {
            let mut rules = Vec::new();
            for ca in &path[position + 1..] {
                for rule in self.broken_names(ca, certificate, position == 0)? {
                    if !rules.contains(&rule) {
                        rules.push(rule);
                    }
                }
            }
            faults.extend(rules.into_iter().map(|rule| path::fault(certificate, rule)));
        }
        let unfit = self.without_policy(path)?;
        faults.extend(unfit.map(|unfit| path::fault(unfit, PathRule::ExplicitPolicy)));
        Ok(faults)
    }

    /// Whether `path`, which breaks no rule up to its last CA, goes on that way with it.
    pub(super) fn can_end(&self, path: &[&Candidate]) -> Result<bool, FindingKind> {
        if let [below @ .., ca] = path {
            for (position, certificate) in below.iter().enumerate() {
                if !self
                    .broken_names(ca, certificate, position == 0)?
                    .is_empty()
                {
                    return Ok(false);
                }
            }
        }
        // A policy that the signer lacks whatever is above says nothing about this path.
        Ok(self.without_policy(path)?.is_none() || policies::unfit(&path[..1]).is_some())
    }

    /// The rules that the names of `below` break among those that `ca` sets.
    pub(super) fn broken_names(
        &self,
        ca: &Candidate,
        below: &Candidate,
        is_last: bool,
    ) -> Result<Vec<PathRule>, FindingKind> {
        self.spend(names::cost(ca, below))?;
        Ok(names::broken(ca, below, is_last))
    }

    /// The certificate of `path`, without its anchor, at which a required policy is missing.
    fn without_policy<'c>(
        &self,
        path: &[&'c Candidate],
    ) -> Result<Option<&'c Candidate>, FindingKind> {
        self.spend(policies::cost(path))?;
        Ok(policies::unfit(path))
    }
}
