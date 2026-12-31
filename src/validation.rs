//! Basic validation (EN 319 102-1): findings about each signature, never an indication.

mod acceptance;
mod algorithm;
mod chain;
mod chronology;
mod container;
mod coverage;
mod digested;
mod document;
mod end_dates;
mod finding;
mod hash;
mod material;
mod time_stamp;
mod verify;

pub use algorithm::{EllipticCurve, ReadAlgorithm};
pub use chain::CertificateChain;
pub use container::{ContainerReport, FileReport, SignatureFileReport};
pub use coverage::{Coverage, DigestCheck, ManifestCoverage, Reached, ReferenceCoverage};
pub use document::DocumentReport;
pub use finding::{
    ChangeRule, Finding, FindingKind, FormatFault, JudgedAt, Material, SignedObject, SubIndication,
};
pub use hash::HashFunction;
pub use material::ValidationMaterial;
pub use time_stamp::TimeStampReport;

use std::time::Duration;

pub(crate) use acceptance::acceptance;
pub(crate) use algorithm::signature_scheme;
pub(crate) use chain::{Chains, InputContext};
pub(crate) use chronology::chronology;
pub(crate) use digested::Digested;
#[cfg(test)]
pub(crate) use digested::{DIGESTS_READ, HASHED};
pub(crate) use end_dates::{
    has_end_date, judge_certificate, judge_digest, judge_hash, judge_value,
};
pub(crate) use time_stamp::{
    certificates_of_other, judge_other, judge_time_stamps, judge_token, judge_token_by,
};
pub(crate) use verify::{Scheme, Verification, verify};

use crate::Certificate;
use crate::jades::Reference;
use crate::time_stamp::TimeStampToken;

/// What validation needs from outside the signature.
#[derive(Debug, Clone, Copy)]
pub struct Context<'a> {
    now: Duration,
    detached_content: Option<&'a [u8]>,
    references: &'a [Reference<'a>],
    trust_anchors: &'a [Certificate],
    tsa_trust_anchors: Option<&'a [Certificate]>,
    material: Option<&'a ValidationMaterial>,
}

impl<'a> Context<'a> {
    /// Validates at `now`, the current time since the Unix epoch.
    #[must_use]
    pub fn new(now: Duration) -> Self {
        Self {
            now,
            detached_content: None,
            references: &[],
            trust_anchors: &[],
            tsa_trust_anchors: None,
            material: None,
        }
    }

    /// Gives the signed content of a signature that does not carry it; one that does ignores it.
    #[must_use]
    pub fn detached_content(mut self, content: &'a [u8]) -> Self {
        self.detached_content = Some(content);
        self
    }

    /// Gives the documents the `sigD` of a JWS or the references of an XML signature name, each by
    /// its URI as written there; no URI is ever fetched, `http` ones included. For a signature that
    /// names a single one, [`detached_content`](Self::detached_content) is enough, which also serves
    /// an XML reference with no `URI` attribute.
    #[must_use]
    pub fn detached_references(mut self, references: &'a [Reference<'a>]) -> Self {
        self.references = references;
        self
    }

    /// Gives the certificates the caller trusts without further proof, where every chain has to end:
    /// root or intermediate CAs, or signing certificates themselves. Without any, none is found.
    #[must_use]
    pub fn trust_anchors(mut self, anchors: &'a [Certificate]) -> Self {
        self.trust_anchors = anchors;
        self
    }

    /// Gives the trust anchors of the TSAs, for which those of
    /// [`trust_anchors`](Self::trust_anchors) no longer count.
    #[must_use]
    pub fn tsa_trust_anchors(mut self, anchors: &'a [Certificate]) -> Self {
        self.tsa_trust_anchors = Some(anchors);
        self
    }

    /// Gives certificates to build chains through besides those the signature carries, and among
    /// which a signing certificate it does not carry is found by its signed digest.
    #[must_use]
    pub fn material(mut self, material: &'a ValidationMaterial) -> Self {
        self.material = Some(material);
        self
    }

    /// The document named `uri` or, if the signature names no other (`single`), the detached content.
    pub(crate) fn document(&self, uri: Option<&str>, single: bool) -> Option<&'a [u8]> {
        self.references
            .iter()
            .find(|reference| Some(reference.uri()) == uri)
            .map(Reference::content)
            .or_else(|| self.detached_content.filter(|_| single))
    }

    pub(crate) fn references(&self) -> &'a [Reference<'a>] {
        self.references
    }

    pub(crate) fn content(&self) -> Option<&'a [u8]> {
        self.detached_content
    }

    pub(crate) fn now(&self) -> Duration {
        self.now
    }

    /// A finding of `kind`, judged now.
    pub(crate) fn finding(&self, kind: FindingKind) -> Finding {
        Finding::new(kind, JudgedAt::Now(self.now))
    }
}

/// Adds `findings`, which take `octets`, to `target` if `left` has room for them, else `past`.
pub(crate) fn extend_within(
    target: &mut Vec<Finding>,
    findings: &[Finding],
    octets: usize,
    left: &mut usize,
    past: &Finding,
) {
    if let Some(rest) = left.checked_sub(octets) {
        *left = rest;
        target.extend_from_slice(findings);
    } else {
        target.push(past.clone());
    }
}

/// What validation found of each signature; it never says that one is valid (ADR-0008).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationReport {
    signatures: Vec<SignatureReport>,
}

impl ValidationReport {
    pub(crate) fn new(signatures: Vec<SignatureReport>) -> Self {
        Self { signatures }
    }

    /// Adds `finding` to every root of the signer tree.
    pub(crate) fn add_to_signatures(&mut self, finding: &Finding) {
        for signature in &mut self.signatures {
            signature.findings.push(finding.clone());
        }
    }

    /// Adds to each signer the findings at its place in `each`, with the octets they take, while
    /// `left` lasts; a signer past it gets `past` instead.
    pub(crate) fn add_to_each_within<'f>(
        &mut self,
        each: impl Iterator<Item = (&'f [Finding], usize)>,
        left: &mut usize,
        past: &Finding,
    ) {
        for (signature, (findings, octets)) in self.signatures.iter_mut().zip(each) {
            extend_within(&mut signature.findings, findings, octets, left, past);
        }
    }

    /// The roots of the signer tree, in encoding order; empty if nothing is signed.
    #[must_use]
    pub fn signatures(&self) -> &[SignatureReport] {
        &self.signatures
    }
}

/// A node of the signer tree: what was read of it and its own findings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureReport {
    pub(crate) summary: SignatureSummary,
    pub(crate) findings: Vec<Finding>,
    pub(crate) chain: Option<CertificateChain>,
    pub(crate) content_time_stamps: Vec<TimeStampReport>,
    pub(crate) signature_time_stamps: Vec<TimeStampReport>,
    pub(crate) countersignatures: Vec<SignatureReport>,
    pub(crate) coverage: Option<Coverage>,
}

impl SignatureReport {
    /// What the signature says, unverified.
    #[must_use]
    pub fn summary(&self) -> &SignatureSummary {
        &self.summary
    }

    /// The findings about this signature alone, not about its time stamps nor countersignatures.
    #[must_use]
    pub fn findings(&self) -> &[Finding] {
        &self.findings
    }

    /// The chain of the signing certificate, `None` if no one reaches a trust anchor. Only the names
    /// and signatures of its certificates were checked.
    #[must_use]
    pub fn chain(&self) -> Option<&CertificateChain> {
        self.chain.as_ref()
    }

    /// The time stamps of the signed content: the tokens in encoding order, then what is not one.
    #[must_use]
    pub fn content_time_stamps(&self) -> &[TimeStampReport] {
        &self.content_time_stamps
    }

    /// The time stamps of the signature value: the tokens in encoding order, then what is not one.
    #[must_use]
    pub fn signature_time_stamps(&self) -> &[TimeStampReport] {
        &self.signature_time_stamps
    }

    /// The countersignatures over its signature value, in encoding order.
    #[must_use]
    pub fn countersignatures(&self) -> &[SignatureReport] {
        &self.countersignatures
    }

    /// What an XML signature protects and what it leaves out, `None` for the other formats.
    ///
    /// It is a fact and never a finding: a signature may cover only a part, or a part that is not
    /// the one you show, and still have no finding for it. Compare it with what you show.
    #[must_use]
    pub fn coverage(&self) -> Option<&Coverage> {
        self.coverage.as_ref()
    }
}

/// What a signature says of itself, read without verifying it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureSummary {
    pub(crate) signing_certificate: Option<Certificate>,
    pub(crate) claimed_signing_time: Option<Duration>,
    pub(crate) algorithm: ReadAlgorithm,
    pub(crate) signature_time_stamp: Option<TimeStampToken>,
}

impl SignatureSummary {
    /// The certificate the signature identifies as the signer's, `None` if it does not carry it
    /// nor, in a report, has the material the one it references.
    #[must_use]
    pub fn signing_certificate(&self) -> Option<&Certificate> {
        self.signing_certificate.as_ref()
    }

    /// When the signer says they signed, since the Unix epoch.
    #[must_use]
    pub fn claimed_signing_time(&self) -> Option<Duration> {
        self.claimed_signing_time
    }

    /// The algorithm of the signature value.
    #[must_use]
    pub fn algorithm(&self) -> &ReadAlgorithm {
        &self.algorithm
    }

    /// The first time stamp of the signature value: a time and a TSA nobody verified.
    #[must_use]
    pub fn signature_time_stamp(&self) -> Option<&TimeStampToken> {
        self.signature_time_stamp.as_ref()
    }
}
