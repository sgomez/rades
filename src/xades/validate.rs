//! Basic validation of the signatures of an XML document.

mod algorithm;
mod certificate;
mod reference;
mod value;

use super::{Document, Signature, read};
use crate::validation::{
    Context, FindingKind, ReadAlgorithm, SignatureReport, SignatureSummary, SignedObject,
    ValidationReport, acceptance,
};
use crate::xml::{self, DSIG, NodeId};

impl Document {
    /// Validates each signature, and its countersignatures, at the time of `context`.
    #[must_use]
    pub fn validate(&self, context: &Context<'_>) -> ValidationReport {
        let budget = xml::Budget::of(&self.xml);
        ValidationReport::new(
            self.signatures
                .iter()
                .zip(&self.located)
                .map(|(signature, located)| {
                    report(&self.xml, signature, located, None, context, &budget)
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

/// The report of `signature`, a countersignature of the signature `parent` if any. It recurses
/// as deep as the reader nests the signer tree.
fn report(
    xml: &xml::Document,
    signature: &Signature,
    located: &read::Located,
    parent: Option<NodeId>,
    context: &Context<'_>,
    budget: &xml::Budget,
) -> SignatureReport {
    let node = located.node;
    let summary = signature.summary();
    let certificate = summary.signing_certificate();
    let mut kinds = reference::check(xml, signature, node, context, budget);
    if parent.is_some_and(|parent| !countersigns(xml, node, parent)) {
        let object = SignedObject::CountersignedValue;
        kinds.push(FindingKind::HashFailure { object });
    }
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
    let countersignatures = signature
        .countersignatures()
        .iter()
        .zip(located.countersignatures())
        .map(|(countersignature, located)| {
            report(xml, countersignature, located, Some(node), context, budget)
        })
        .collect();
    SignatureReport {
        summary,
        findings,
        content_time_stamps: Vec::new(),
        signature_time_stamps: Vec::new(),
        countersignatures,
    }
}

/// Whether a reference of the signature `node` points at the `ds:SignatureValue` of `parent`.
fn countersigns(xml: &xml::Document, node: NodeId, parent: NodeId) -> bool {
    let value = xml.child(parent, DSIG, "SignatureValue");
    value.is_some()
        && read::references(xml, node).any(|reference| xml.reference_target(reference) == value)
}
