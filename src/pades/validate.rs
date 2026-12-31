//! Basic validation of the signatures and document time stamps of a PDF.

use std::sync::Arc;

use super::{Document, FieldSignature, SignatureContent, SignatureField, SignatureKind};
use crate::cades::{DecodedSignature, Signer};
use crate::pdf::{self, Budget, PdfError};
use crate::validation::{
    Chains, Context, Digested, DocumentReport, Finding, FindingKind, FormatFault, HashFunction,
    InputContext, Material, Nested, ReadAlgorithm, SignatureReport, SignatureSummary, SignedObject,
    TimeStampReport, certificates_of_other, judge_hash, judge_other, judge_token,
};

impl Document<'_> {
    /// Validates each signature and each document time stamp at the time of `context`, over the
    /// bytes of the PDF its `/ByteRange` covers; a detached content of `context` is ignored.
    ///
    /// Each one also has a [`ChangeNotAllowed`](FindingKind::ChangeNotAllowed) for every change after
    /// it that its certification or, without one, the general rule does not allow (ADR-0009), and
    /// one for every change that breaks its field locks: those that the `/Lock` of its field and its
    /// `FieldMDP` had in its own revision. A
    /// [`RevisionNotAnalysed`](FindingKind::RevisionNotAnalysed) stands for every revision after it
    /// whose changes are not known. In a PDF made to have too many of all these, a signature may
    /// have only the first ones.
    ///
    /// A document time stamp that passed proves that every signature before it in the file existed by
    /// then (see [`BestSignatureTime`](crate::validation::BestSignatureTime)).
    ///
    /// A signature that a later revision removed, or replaced by another, has no report: only
    /// [`revisions_after_signing`](Self::revisions_after_signing) tells of it.
    #[must_use]
    pub fn validate(&self, context: &Context<'_>) -> DocumentReport {
        let chains = Chains::new(context);
        let context = &InputContext::new(context, &chains);
        let file = self.pdf.bytes;
        let reader = self.pdf.reader();
        let history = self.history();
        let revisions = |field: &SignatureField, signature: &FieldSignature| {
            let offset = field.holder().and_then(|id| reader.offset(id));
            let whole = signature.covered_revision(file, offset, &Budget::default());
            let later = history.findings(field, signature).into_iter();
            Revisions {
                bad_range: matches!(whole, Ok(None) | Err(_)).then(|| {
                    context.finding(FindingKind::FormatFailure {
                        fault: FormatFault::InvalidByteRange,
                    })
                }),
                later: later.map(|kind| context.finding(kind)).collect(),
            }
        };
        let filled = |field| Some((field, SignatureField::signature(field)?));
        let filled = || self.fields.iter().filter_map(filled);

        let mut document_time_stamps = Vec::new();
        let mut proofs = Vec::new();
        for (field, signature) in filled() {
            let Some(mut stamp) = signature.time_stamp_report(file, context) else {
                continue;
            };
            let revisions = revisions(field, signature);
            stamp.amend(|findings| revisions.add_to(findings));
            if stamp.passed() {
                proofs.push((signature, Arc::new(stamp.clone())));
            }
            document_time_stamps.push((field.name().to_owned(), stamp));
        }
        let mut signatures = Vec::new();
        for (field, signature) in filled() {
            let SignatureContent::Cms(decoded) = signature.content() else {
                continue;
            };
            let revisions = revisions(field, signature);
            let covers = |stamp| revisions.bad_range.is_none() && signature.is_before(stamp);
            let proofs = proofs.iter().filter(|(stamp, _)| covers(stamp));
            let proofs: Vec<_> = proofs.map(|(_, report)| Arc::clone(report)).collect();
            let covered = signature.covered(file);
            let context = &context.stamped_by(&proofs);
            let mut node = signature.report(decoded, covered.as_deref(), context);
            node.amend(|findings| revisions.add_to(findings));
            signatures.push((field.name().to_owned(), node));
        }
        DocumentReport {
            signatures,
            document_time_stamps,
            validation_time: context.now(),
            constraints: context.used_constraints(),
        }
    }
}

/// What is found of the revision a signature or document time stamp covers and of those after it.
struct Revisions {
    bad_range: Option<Finding>,
    later: Vec<Finding>,
}

impl Revisions {
    fn add_to(self, findings: &mut Vec<Finding>) {
        findings.splice(0..0, self.bad_range);
        findings.extend(self.later);
    }
}

impl FieldSignature {
    /// What the signature says of itself, without verifying it, its `/M` being the claimed signing
    /// time of a CMS without `signing-time`; `None` if the `/Contents` are not a CMS.
    #[must_use]
    pub fn summary(&self) -> Option<SignatureSummary> {
        match self.content() {
            SignatureContent::Cms(decoded) => Some(self.summary_of(decoded.signers().first())),
            _ => None,
        }
    }

    fn summary_of(&self, signer: Option<&Signer>) -> SignatureSummary {
        let mut summary = signer.map_or_else(
            || SignatureSummary {
                signing_certificate: None,
                claimed_signing_time: None,
                algorithm: ReadAlgorithm::Unsupported(String::new()),
                signature_time_stamp: None,
            },
            Signer::summary,
        );
        summary.claimed_signing_time = summary.claimed_signing_time.or_else(|| {
            self.signing_time()
                .map(|time| time.date_time().unix_duration())
        });
        summary
    }

    /// The report of a document time stamp, `None` for anything else.
    fn time_stamp_report(
        &self,
        file: &[u8],
        context: &InputContext<'_>,
    ) -> Option<TimeStampReport> {
        match self.content() {
            SignatureContent::TimeStamp(token) => {
                let covered = self.covered(file);
                let covered = covered.as_deref().map(Digested::new);
                let carried = context.pool(|| token.certificates().to_vec());
                let context = &context.carrying(&carried);
                let object = &SignedObject::Content;
                Some(judge_token(token, object, covered.as_ref(), context))
            }
            SignatureContent::Raw { .. } if self.kind() == SignatureKind::DocumentTimeStamp => {
                let carried = context.pool(|| certificates_of_other(self.contents()));
                Some(judge_other(self.contents(), &context.carrying(&carried)))
            }
            _ => None,
        }
    }

    /// Whether all it covers and its `/Contents` are among the bytes that `stamp`, whose
    /// `/ByteRange` is whole, covers before its own.
    fn is_before(&self, stamp: &Self) -> bool {
        match (self.byte_range(), stamp.byte_range()) {
            (Ok([.., last]), Ok([first, ..])) => last.end <= first.end,
            _ => false,
        }
    }

    /// The report of its first signer, the only one that a PDF signature may have.
    fn report(
        &self,
        decoded: &DecodedSignature,
        covered: Option<&[u8]>,
        context: &InputContext<'_>,
    ) -> SignatureReport {
        let carried = context.pool(|| decoded.carried_certificates());
        let context = &context.carrying(&carried);
        // Its CMS is over the SHA-1 of the bytes, which it encapsulates.
        let over_sha1 = self.sub_filter() == Some("adbe.pkcs7.sha1");
        let digest = covered
            .filter(|_| over_sha1)
            .map(|covered| HashFunction::Sha1.digest(covered));
        let object = digest.as_deref().or(covered).map(Digested::new);
        let signers = decoded.signers();
        let summary = self.summary_of(signers.first());
        let mut report = if let Some(signer) = signers.first() {
            signer.report(summary, &SignedObject::Content, object.as_ref(), context)
        } else {
            // Nobody signs it.
            let kinds = vec![FindingKind::NoSigningCertificateFound];
            let chain = context.signer_chain(None);
            SignatureReport::new(summary, kinds, chain, Nested::default(), context)
        };
        let several = (signers.len() != 1).then(|| {
            let fault = FormatFault::NotOneSigner;
            context.finding(FindingKind::FormatFailure { fault })
        });
        let sha1 = Ok::<_, String>(HashFunction::Sha1);
        let weak = judge_hash(sha1, Material::MessageDigest, context.terms());
        let weak = weak.filter(|_| over_sha1).map(|kind| context.finding(kind));
        report.amend(|findings| {
            // The signer may use SHA-1 too.
            let weak = weak.filter(|finding| !findings.contains(finding));
            findings.splice(0..0, several);
            findings.extend(weak);
        });
        report
    }

    /// The bytes its `/ByteRange` covers; `None` if it has no usable one, or its ranges overlap or
    /// go back.
    fn covered(&self, file: &[u8]) -> Option<Vec<u8>> {
        let ranges = self.byte_range().ok().filter(|ranges| !ranges.is_empty())?;
        if !ranges.is_sorted_by(|one, next| one.end <= next.start) {
            return None;
        }
        let parts: Vec<_> = ranges.iter().map(|range| &file[range.clone()]).collect();
        Some(parts.concat())
    }

    /// Where the revision of the file ends that its `/ByteRange` covers, all but the `/Contents`, and
    /// in it its dictionary, whose object is at `offset`; `None` if it covers none.
    pub(super) fn covered_revision(
        &self,
        file: &[u8],
        offset: Option<usize>,
        budget: &Budget,
    ) -> Result<Option<usize>, PdfError> {
        let Ok([before, after]) = self.byte_range() else {
            return Ok(None);
        };
        let whole = before.start == 0 && offset.is_some_and(|offset| offset < before.end);
        let left_out = file.get(before.end..after.start).filter(|_| whole);
        let (Some(left_out), Some(covered)) = (left_out, file.get(..after.end)) else {
            return Ok(None);
        };
        budget.spend(left_out.len())?;
        if pdf::hex_string(left_out).as_deref() != Some(self.contents()) {
            return Ok(None);
        }
        let (end, read) = pdf::revision_end(covered);
        budget.spend(read)?;
        Ok(end)
    }
}
