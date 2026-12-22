//! Basic validation of the signatures of an XML document.

mod algorithm;
mod certificate;
mod reference;
mod time_stamp;
mod value;

use super::{Document, Signature};
use crate::validation::{
    Context, FindingKind, ReadAlgorithm, SignatureReport, SignatureSummary, ValidationReport,
    acceptance, chronology,
};
use crate::xml::{self, NodeId};

impl Document {
    /// Validates each signature at the time of `context`.
    #[must_use]
    pub fn validate(&self, context: &Context<'_>) -> ValidationReport {
        ValidationReport::new(
            self.signatures
                .iter()
                .zip(&self.located)
                .map(|(signature, located)| report(&self.xml, signature, located.node, context))
                .collect(),
        )
    }
}

impl Signature {
    /// What the signature says of itself, without verifying it.
    #[must_use]
    pub fn summary(&self) -> SignatureSummary {
        let certificate = certificate::signer(self);
        SignatureSummary {
            claimed_signing_time: self
                .signing_time()
                .map(|time| time.date_time().unix_duration()),
            algorithm: ReadAlgorithm::new(algorithm::scheme(self), certificate),
            signing_certificate: certificate.cloned(),
            signature_time_stamp: self
                .signature_time_stamps()
                .iter()
                .find_map(|property| property.stamps.tokens.first())
                .cloned(),
        }
    }
}

/// The report of `signature`, which is the element `node`.
fn report(
    xml: &xml::Document,
    signature: &Signature,
    node: NodeId,
    context: &Context<'_>,
) -> SignatureReport {
    let summary = signature.summary();
    let certificate = summary.signing_certificate();
    let references = reference::References::new(xml, signature, node, context);
    let mut kinds = references.check();
    kinds.extend(certificate::check(signature, certificate));
    if let Some(certificate) = certificate {
        kinds.extend(value::check(xml, signature, node, certificate));
    }
    kinds.extend(algorithm::judge(signature, certificate, context.now()));
    kinds.push(FindingKind::NoCertificateChainFound);
    let mut findings: Vec<_> = kinds
        .into_iter()
        .map(|kind| context.finding(kind))
        .collect();
    findings.extend(acceptance(&summary, context));
    let content_time_stamps = time_stamp::content(signature, &references, context);
    let signature_time_stamps = time_stamp::signature(xml, signature, node, context);
    findings.extend(chronology(
        certificate,
        &content_time_stamps,
        &signature_time_stamps,
    ));
    SignatureReport {
        summary,
        findings,
        content_time_stamps,
        signature_time_stamps,
        countersignatures: Vec::new(),
    }
}
