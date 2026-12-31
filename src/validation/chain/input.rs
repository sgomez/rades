//! What validating one input shares, and the chains it asks for.

use std::borrow::Borrow;
use std::ops::Deref;
use std::sync::Arc;
use std::time::Duration;

use super::{Chains, Gaps, JudgedChain, Pool};
use crate::Certificate;
use crate::jades::Reference;
use crate::validation::{Context, FindingKind, Material, TimeStampReport, judge_certificate};

/// A [`Context`] with what validating one input shares.
#[derive(Clone, Copy)]
pub(crate) struct InputContext<'a> {
    pub(super) context: Context<'a>,
    pub(super) chains: &'a Chains,
    /// The certificates of the signature or time stamp being validated.
    carried: Option<&'a Pool>,
    document_time_stamps: &'a [Arc<TimeStampReport>],
}

impl<'a> InputContext<'a> {
    pub(crate) fn new(context: &Context<'a>, chains: &'a Chains) -> Self {
        Self {
            context: *context,
            chains,
            carried: None,
            document_time_stamps: &[],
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

    /// The same for a signature with these document time stamps after it, which passed.
    pub(crate) fn stamped_by<'b>(
        &'b self,
        document_time_stamps: &'b [Arc<TimeStampReport>],
    ) -> InputContext<'b> {
        InputContext {
            document_time_stamps,
            ..*self
        }
    }

    pub(in crate::validation) fn document_time_stamps(&self) -> &'a [Arc<TimeStampReport>] {
        self.document_time_stamps
    }

    /// The chain of the certificate of a signer.
    pub(crate) fn signer_chain(&self, certificate: Option<&Certificate>) -> JudgedChain {
        self.signer_chain_at(certificate, self.now())
    }

    /// The same for a signature that existed at `at`.
    pub(in crate::validation) fn signer_chain_at(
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
            let weak = judge_certificate(certificate, material, self.terms());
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
