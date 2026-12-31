//! Validation (EN 319 102-1, section 5.5): the findings about each signature and its verdict.

mod acceptance;
mod algorithm;
mod best_signature_time;
mod chain;
mod chronology;
mod constraints;
mod container;
mod coverage;
mod digested;
mod document;
mod end_dates;
mod finding;
mod hash;
mod material;
mod missing;
mod revocation_fault;
mod sub_indication;
mod time_stamp;
mod verdict;
mod verify;

pub use algorithm::{EllipticCurve, ReadAlgorithm};
pub use best_signature_time::BestSignatureTime;
pub use chain::{CertificateChain, RevocationData};
pub(crate) use constraints::Terms;
pub use constraints::{Constraints, DatedAlgorithm};
pub use container::{ContainerReport, FileReport, SignatureFileReport};
pub use coverage::{Coverage, DigestCheck, ManifestCoverage, Reached, ReferenceCoverage};
pub use document::DocumentReport;
pub use finding::{
    ChangeRule, Finding, FindingKind, FormatFault, JudgedAt, Material, PathRule, SignedObject,
};
pub use hash::HashFunction;
pub use material::ValidationMaterial;
pub use missing::MissingMaterial;
pub use revocation_fault::{ResponderFault, RevocationDataFault};
pub use sub_indication::SubIndication;
pub use time_stamp::TimeStampReport;
pub use verdict::{Indication, Verdict};

use std::sync::Arc;
use std::time::Duration;

use acceptance::acceptance;
pub(crate) use algorithm::signature_scheme;
use best_signature_time::chain_at;
use chain::Gaps;
pub(crate) use chain::{Chains, InputContext, JudgedChain};
use chronology::chronology;
pub(crate) use digested::Digested;
#[cfg(test)]
pub(crate) use digested::{DIGESTS_READ, HASHED};
use end_dates::judge_certificate;
pub(crate) use end_dates::{has_end_date, judge_digest, judge_hash, judge_value};
use missing::Missing;
pub(crate) use time_stamp::{
    certificates_of_other, judge_other, judge_time_stamps, judge_token, judge_token_by,
};
use verdict::Circumstances;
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
    existed_at: Option<Duration>,
    constraints: Constraints,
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
            existed_at: None,
            constraints: Constraints::default(),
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
    /// They break no rule of path validation, whatever their extensions and dates say.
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
    /// which a signing certificate it does not carry is found by its signed digest; and the
    /// revocation data without which no certificate is known not to be revoked, but a trust anchor or
    /// one with `noRevAvail` or `valassured-ST-certs`.
    #[must_use]
    pub fn material(mut self, material: &'a ValidationMaterial) -> Self {
        self.material = Some(material);
        self
    }

    /// Vouches that the whole input already existed at `time`, since the Unix epoch, as an archive of
    /// yours may prove. It counts for each signature and countersignature that no time stamp proves
    /// earlier, and never for a time stamp, which is judged at the current time.
    ///
    /// Give only a time you can prove: one before the certificate of a signer was valid makes its
    /// verdict `TOTAL-FAILED/NOT_YET_VALID`.
    #[must_use]
    pub fn existed_at(mut self, time: Duration) -> Self {
        self.existed_at = Some(time);
        self
    }

    /// Sets the constraints that every signature, countersignature and time stamp is held to, instead
    /// of the strict ones.
    #[must_use]
    pub fn constraints(mut self, constraints: Constraints) -> Self {
        self.constraints = constraints;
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

    pub(crate) fn used_constraints(&self) -> Constraints {
        self.constraints
    }

    /// To judge now.
    pub(crate) fn terms(&self) -> Terms {
        self.terms_at(self.now)
    }

    pub(crate) fn terms_at(&self, at: Duration) -> Terms {
        Terms {
            at,
            constraints: self.constraints,
        }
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

/// The report of each signature. There is no verdict for all of them: which signatures are expected is
/// yours to know (ADR-0008).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationReport {
    signatures: Vec<SignatureReport>,
    validation_time: Duration,
    constraints: Constraints,
}

impl ValidationReport {
    pub(crate) fn new(signatures: Vec<SignatureReport>, context: &Context<'_>) -> Self {
        Self {
            signatures,
            validation_time: context.now,
            constraints: context.constraints,
        }
    }

    /// Adds `finding` to every root of the signer tree.
    pub(crate) fn add_to_signatures(&mut self, finding: &Finding) {
        for signature in &mut self.signatures {
            signature.amend(|findings| findings.push(finding.clone()));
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
            signature.amend(|own| extend_within(own, findings, octets, left, past));
        }
    }

    /// The roots of the signer tree, in encoding order; empty if nothing is signed.
    #[must_use]
    pub fn signatures(&self) -> &[SignatureReport] {
        &self.signatures
    }

    /// The current time of the [`Context`] it was validated at, since the Unix
    /// epoch, always by the process for signatures with time (EN 319 102-1, section 5.5).
    #[must_use]
    pub fn validation_time(&self) -> Duration {
        self.validation_time
    }

    /// The constraints of the [`Context`] it was validated with.
    #[must_use]
    pub fn constraints(&self) -> Constraints {
        self.constraints
    }

    /// What the caller may fetch to change some verdict, without duplicates: see
    /// [`MissingMaterial`] for the loop. Empty without trust anchors.
    #[must_use]
    pub fn missing(&self) -> Vec<MissingMaterial> {
        let mut missing = Missing::default();
        self.add_missing(&mut missing);
        missing.entries()
    }

    fn add_missing(&self, missing: &mut Missing) {
        for signature in &self.signatures {
            signature.add_missing(missing);
        }
    }
}

/// A node of the signer tree: what was read of it, its own findings and its verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureReport {
    summary: SignatureSummary,
    findings: Vec<Finding>,
    verdict: Verdict,
    best_signature_time: BestSignatureTime,
    chain: Option<CertificateChain>,
    gaps: Gaps,
    content_time_stamps: Vec<TimeStampReport>,
    signature_time_stamps: Vec<TimeStampReport>,
    document_time_stamps: Vec<Arc<TimeStampReport>>,
    constraints: Constraints,
    countersignatures: Vec<SignatureReport>,
    coverage: Option<Coverage>,
}

/// The reports of what a signature carries.
#[derive(Default)]
pub(crate) struct Nested {
    pub(crate) content_time_stamps: Vec<TimeStampReport>,
    pub(crate) signature_time_stamps: Vec<TimeStampReport>,
    pub(crate) countersignatures: Vec<SignatureReport>,
}

impl SignatureReport {
    /// The report of a signature of which its format found `kinds`, with the findings that are the
    /// same in every format.
    pub(crate) fn new(
        summary: SignatureSummary,
        mut kinds: Vec<FindingKind>,
        judged: JudgedChain,
        nested: Nested,
        context: &InputContext<'_>,
    ) -> Self {
        let best_signature_time = BestSignatureTime::of(&nested.signature_time_stamps, context);
        let certificate = summary.signing_certificate();
        let judged = chain_at(judged, certificate, best_signature_time.time(), context);
        let revoked = certificate.and_then(|certificate| judged.revoked(certificate));
        kinds.extend(judged.kinds);
        let findings = kinds.into_iter().map(|kind| context.finding(kind));
        let mut findings: Vec<_> = findings.collect();
        findings.extend(acceptance(&summary, best_signature_time, context));
        findings.extend(chronology(
            certificate,
            revoked,
            &nested.content_time_stamps,
            &nested.signature_time_stamps,
            context.document_time_stamps(),
        ));
        let circumstances = Circumstances {
            certificate: summary.signing_certificate(),
            chain: judged.chain.as_ref(),
            best_signature_time: best_signature_time.time(),
            content_time_stamps: &nested.content_time_stamps,
            signature_time_stamps: &nested.signature_time_stamps,
            document_time_stamps: context.document_time_stamps(),
            constraints: context.constraints,
        };
        Self {
            verdict: Verdict::derive(&findings, &circumstances),
            best_signature_time,
            summary,
            findings,
            chain: judged.chain,
            gaps: judged.gaps,
            content_time_stamps: nested.content_time_stamps,
            signature_time_stamps: nested.signature_time_stamps,
            document_time_stamps: context.document_time_stamps().to_vec(),
            constraints: context.constraints,
            countersignatures: nested.countersignatures,
            coverage: None,
        }
    }

    /// Adds what it lacks, and what each node below it does.
    fn add_missing(&self, missing: &mut Missing) {
        missing.add(&self.verdict, &self.gaps);
        let stamps = self.content_time_stamps.iter();
        for stamp in stamps.chain(&self.signature_time_stamps) {
            stamp.add_missing(missing);
        }
        for countersignature in &self.countersignatures {
            countersignature.add_missing(missing);
        }
    }

    pub(crate) fn with_coverage(mut self, coverage: Coverage) -> Self {
        self.coverage = Some(coverage);
        self
    }

    /// Changes the findings, and the verdict with them.
    pub(crate) fn amend(&mut self, change: impl FnOnce(&mut Vec<Finding>)) {
        change(&mut self.findings);
        let circumstances = Circumstances {
            certificate: self.summary.signing_certificate(),
            chain: self.chain.as_ref(),
            best_signature_time: self.best_signature_time.time(),
            content_time_stamps: &self.content_time_stamps,
            signature_time_stamps: &self.signature_time_stamps,
            document_time_stamps: &self.document_time_stamps,
            constraints: self.constraints,
        };
        self.verdict = Verdict::derive(&self.findings, &circumstances);
    }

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

    /// The verdict on this signature alone, whatever that of its countersignatures. Of its time
    /// stamps, only those that passed count.
    #[must_use]
    pub fn verdict(&self) -> &Verdict {
        &self.verdict
    }

    /// The time at which the verdict takes this signature to have existed, and what proves it. That
    /// of a countersignature is its own.
    #[must_use]
    pub fn best_signature_time(&self) -> BestSignatureTime {
        self.best_signature_time
    }

    /// The chain of the signing certificate, `None` if no one reaches a trust anchor. What is wrong
    /// with its certificates is in [`findings`](Self::findings).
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
