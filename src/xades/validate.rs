//! Basic validation of the signatures of an XML document.

mod algorithm;
mod certificate;
mod reference;
mod value;

use super::{Document, Signature};
use crate::validation::{
    Context, FindingKind, ReadAlgorithm, SignatureReport, SignatureSummary, ValidationReport,
    acceptance,
};
use crate::xml::{self, NodeId};

impl Document {
    /// Validates each signature at the time of `context`.
    #[must_use]
    pub fn validate(&self, context: &Context<'_>) -> ValidationReport {
        let budget = xml::Budget::of(&self.xml);
        ValidationReport::new(
            self.signatures
                .iter()
                .zip(&self.located)
                .map(|(signature, located)| {
                    report(&self.xml, signature, located.node, context, &budget)
                })
                .collect(),
        )
    }
}

impl Signature {
    /// What the signature says of itself, without verifying it; signed properties that none of
    /// its references reaches are not a claim of the signer.
    #[must_use]
    pub fn summary(&self) -> SignatureSummary {
        let certificate = certificate::signer(self);
        SignatureSummary {
            claimed_signing_time: self
                .claims()
                .and_then(Signature::signing_time)
                .map(|time| time.date_time().unix_duration()),
            algorithm: ReadAlgorithm::new(algorithm::scheme(self), certificate),
            signing_certificate: certificate.cloned(),
            signature_time_stamp: None,
        }
    }
}

/// The report of `signature`, which is the element `node`.
fn report(
    xml: &xml::Document,
    signature: &Signature,
    node: NodeId,
    context: &Context<'_>,
    budget: &xml::Budget,
) -> SignatureReport {
    let summary = signature.summary();
    let certificate = summary.signing_certificate();
    let mut kinds = reference::check(xml, signature, node, context, budget);
    kinds.extend(certificate::check(signature, certificate));
    if let Some(certificate) = certificate {
        kinds.extend(value::check(xml, signature, node, certificate, budget));
    }
    kinds.extend(algorithm::judge(signature, certificate, context.now()));
    kinds.push(FindingKind::NoCertificateChainFound);
    let mut findings: Vec<_> = kinds
        .into_iter()
        .map(|kind| context.finding(kind))
        .collect();
    findings.extend(acceptance(&summary, context));
    SignatureReport {
        summary,
        findings,
        content_time_stamps: Vec::new(),
        signature_time_stamps: Vec::new(),
        countersignatures: Vec::new(),
    }
}
