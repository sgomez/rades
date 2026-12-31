//! The chain that validation reports, and the revocation data that decided it.

use std::sync::Arc;
use std::time::Duration;

use super::freshness::is_fresh;
use super::path::is_exempt;
use super::status::Role;
use super::{Gaps, Id};
use crate::ocsp::OcspResponse;
use crate::validation::{Constraints, FindingKind};
use crate::{Certificate, Crl};

/// The chain of a certificate, if it has one, and what is wrong with it or that there is none.
pub(crate) struct JudgedChain {
    pub(in crate::validation) chain: Option<CertificateChain>,
    pub(in crate::validation) kinds: Vec<FindingKind>,
    pub(in crate::validation) gaps: Gaps,
}

impl JudgedChain {
    /// That there is none, with the certificates whose issuers are missing.
    pub(super) fn none(ends: Vec<Arc<Certificate>>) -> Self {
        Self {
            chain: None,
            kinds: vec![FindingKind::NoCertificateChainFound],
            gaps: Gaps::of_ends(ends),
        }
    }
}

/// The certificates from that of a signer or a TSA to a trust anchor, both included.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateChain {
    pub(super) certificates: Vec<Arc<Certificate>>,
    /// That used for each certificate.
    pub(super) revocation_data: Vec<Option<Data>>,
    pub(super) dates: Vec<Dates>,
}

/// When the data that decided for a certificate, a responder's too, was issued and is due again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Dates {
    pub(super) certificate: Id,
    pub(super) role: Role,
    pub(super) this_update: Duration,
    pub(super) next_update: Option<Duration>,
}

impl Dates {
    pub(super) fn is_fresh(&self, at: Duration, constraints: &Constraints) -> bool {
        let maximum = self.role.maximum_age(constraints);
        is_fresh(self.this_update, self.next_update, maximum, at)
    }
}

/// The revocation data of a chain, shared with the report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Data {
    Crl(Box<Crl>),
    Ocsp(Arc<OcspResponse>),
}

/// What told that a certificate was not revoked, or that it was.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RevocationData<'a> {
    /// A CRL of its issuer.
    Crl(&'a Crl),
    /// An OCSP response of its issuer or of a responder that this issued.
    Ocsp(&'a OcspResponse),
}

impl CertificateChain {
    /// Each certificate before the one of its issuer, the trust anchor last; it is the only one if
    /// the signer's or the TSA's is itself an anchor.
    pub fn certificates(&self) -> impl ExactSizeIterator<Item = &Certificate> {
        self.certificates.iter().map(AsRef::as_ref)
    }

    /// The revocation data that decided for each of [`certificates`](Self::certificates), in their
    /// order: the latest acceptable one. `None` without any, as for the trust anchor or a certificate
    /// that needs none.
    pub fn revocation_data(&self) -> impl ExactSizeIterator<Item = Option<RevocationData<'_>>> {
        let data = self.revocation_data.iter();
        data.map(|data| {
            data.as_ref().map(|data| match data {
                Data::Crl(crl) => RevocationData::Crl(crl),
                Data::Ocsp(response) => RevocationData::Ocsp(response),
            })
        })
    }

    /// Whether the revocation data used for `certificate` is fresh at `at` by `constraints`.
    pub(in crate::validation) fn has_fresh_data(
        &self,
        certificate: &Id,
        at: Duration,
        constraints: &Constraints,
    ) -> bool {
        let mut dates = self.dates.iter();
        let used = dates.find(|dates| dates.certificate == *certificate);
        used.is_some_and(|used| used.is_fresh(at, constraints))
    }

    /// Whether the certificate of the signer or the TSA is known not to be revoked, unless a finding
    /// says that it is: from revocation data, or because it needs none, as a trust anchor.
    pub(in crate::validation) fn has_own_status(&self) -> bool {
        self.certificates.len() == 1
            || self.revocation_data.first().is_some_and(Option::is_some)
            || self.certificates.first().is_some_and(|c| is_exempt(c))
    }
}

impl JudgedChain {
    /// When `certificate` was revoked; `None` if it was not, or is only on hold.
    pub(in crate::validation) fn revoked(&self, certificate: &Certificate) -> Option<Duration> {
        let own = certificate.sha256();
        self.kinds.iter().find_map(|kind| match kind {
            FindingKind::CertificateRevoked {
                certificate, time, ..
            } if *certificate == own => Some(*time),
            _ => None,
        })
    }
}
