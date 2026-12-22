//! Basic validation of the signatures of an XML document.

mod algorithm;
mod certificate;
mod coverage;
mod documents;
mod reference;
mod time_stamp;
mod value;

#[cfg(test)]
mod tests;

use self::documents::Documents;
use super::{Document, Signature, read};
use crate::validation::{
    Context, FindingKind, ReadAlgorithm, SignatureReport, SignatureSummary, SignedObject,
    ValidationReport, acceptance, chronology,
};
use crate::xml::{self, DSIG, NodeId};

impl Document {
    /// Validates each signature, and its countersignatures, at the time of `context`.
    #[must_use]
    pub fn validate(&self, context: &Context<'_>) -> ValidationReport {
        let documents = Documents::of(context);
        let budget = xml::Budget::of(&self.xml, documents.size());
        let elements = coverage::Elements::of(&self.xml);
        ValidationReport::new(
            self.signatures
                .iter()
                .zip(&self.located)
                .map(|(signature, located)| {
                    report(&elements, signature, located, None, &documents, &budget)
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
            signature_time_stamp: self
                .signature_time_stamps()
                .iter()
                .find_map(|property| property.stamps.tokens.first())
                .cloned(),
        }
    }
}

/// The report of `signature`, a countersignature of the signature `parent` if any. It recurses
/// as deep as the reader nests the signer tree.
fn report(
    elements: &coverage::Elements<'_>,
    signature: &Signature,
    located: &read::Located,
    parent: Option<NodeId>,
    documents: &Documents<'_>,
    budget: &xml::Budget,
) -> SignatureReport {
    let context = documents.context();
    let node = located.node;
    let xml = elements.xml();
    let summary = signature.summary();
    let certificate = summary.signing_certificate();
    let references = reference::References::new(xml, signature, node, documents, budget);
    let (mut kinds, coverage) = references.check(elements);
    if parent.is_some_and(|parent| !countersigns(xml, node, parent)) {
        let object = SignedObject::CountersignedValue;
        kinds.push(FindingKind::HashFailure { object });
    }
    kinds.extend(certificate::check(signature, certificate));
    if let Some(certificate) = certificate {
        kinds.extend(value::check(xml, signature, node, certificate, budget));
    }
    let members = references.members();
    kinds.extend(algorithm::judge(
        signature,
        members,
        certificate,
        context.now(),
    ));
    kinds.push(FindingKind::NoCertificateChainFound);
    let mut findings: Vec<_> = kinds
        .into_iter()
        .map(|kind| context.finding(kind))
        .collect();
    findings.extend(acceptance(&summary, context));
    let content_time_stamps = time_stamp::content(signature, &references, context);
    let signature_time_stamps = time_stamp::signature(xml, signature, node, context, budget);
    findings.extend(chronology(
        certificate,
        &content_time_stamps,
        &signature_time_stamps,
    ));
    let countersignatures = signature
        .countersignatures()
        .iter()
        .zip(located.countersignatures())
        .map(|(countersignature, located)| {
            report(
                elements,
                countersignature,
                located,
                Some(node),
                documents,
                budget,
            )
        })
        .collect();
    SignatureReport {
        summary,
        findings,
        content_time_stamps,
        signature_time_stamps,
        countersignatures,
        coverage: Some(coverage),
    }
}

/// Whether a reference of the signature `node` points at the `ds:SignatureValue` of `parent`.
fn countersigns(xml: &xml::Document, node: NodeId, parent: NodeId) -> bool {
    let value = xml.child(parent, DSIG, "SignatureValue");
    value.is_some()
        && read::references(xml, node).any(|reference| xml.reference_target(reference) == value)
}
