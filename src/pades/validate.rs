//! Basic validation of the signatures and document time stamps of a PDF.

use super::{Document, FieldSignature, SignatureContent, SignatureKind};
use crate::ber::Element;
use crate::cades::{DecodedSignature, Signer};
use crate::pdf;
use crate::validation::{
    Context, DocumentReport, FindingKind, FormatFault, HashFunction, Material, ReadAlgorithm,
    SignatureReport, SignatureSummary, SignedObject, acceptance, judge_hash, judge_other,
    judge_token,
};

impl Document<'_> {
    /// Validates each signature and each document time stamp at the time of `context`, over the
    /// bytes of the PDF its `/ByteRange` covers; a detached content of `context` is ignored.
    #[must_use]
    pub fn validate(&self, context: &Context<'_>) -> DocumentReport {
        let file = self.pdf.bytes;
        let reader = self.pdf.reader();
        let mut report = DocumentReport {
            signatures: Vec::new(),
            document_time_stamps: Vec::new(),
        };
        for field in &self.fields {
            let Some(signature) = field.signature() else {
                continue;
            };
            let covered = signature.covered(file);
            let covered = covered.as_deref();
            let offset = field.holder().and_then(|id| reader.offset(id));
            let bad_range = (!signature.covers_its_revision(file, offset)).then(|| {
                context.finding(FindingKind::FormatFailure {
                    fault: FormatFault::InvalidByteRange,
                })
            });
            let name = field.name().to_owned();
            let mut stamp = match signature.content() {
                SignatureContent::Cms(decoded) => {
                    let mut node = signature.report(decoded, covered, context);
                    node.findings.splice(0..0, bad_range);
                    report.signatures.push((name, node));
                    continue;
                }
                SignatureContent::TimeStamp(token) => {
                    judge_token(token, &SignedObject::Content, covered, context)
                }
                SignatureContent::Raw { .. }
                    if signature.kind() == SignatureKind::DocumentTimeStamp =>
                {
                    let contents = signature.contents();
                    let unpadded = Element::first(contents).map_or(contents, |e| e.raw());
                    judge_other(unpadded, context)
                }
                SignatureContent::Raw { .. } | SignatureContent::Unfilled => continue,
            };
            stamp.findings.splice(0..0, bad_range);
            report.document_time_stamps.push((name, stamp));
        }
        report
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

    /// The report of its first signer, the only one that a PDF signature may have.
    fn report(
        &self,
        decoded: &DecodedSignature,
        covered: Option<&[u8]>,
        context: &Context<'_>,
    ) -> SignatureReport {
        // Its CMS is over the SHA-1 of the bytes, which it encapsulates.
        let over_sha1 = self.sub_filter() == Some("adbe.pkcs7.sha1");
        let digest = covered
            .filter(|_| over_sha1)
            .map(|covered| HashFunction::Sha1.digest(covered));
        let object = digest.as_deref().or(covered);
        let signers = decoded.signers();
        let summary = self.summary_of(signers.first());
        let mut report = match signers.first() {
            Some(signer) => signer.report(summary, &SignedObject::Content, object, context),
            None => unsigned(summary, context),
        };
        if signers.len() != 1 {
            let fault = FormatFault::NotOneSigner;
            let finding = context.finding(FindingKind::FormatFailure { fault });
            report.findings.insert(0, finding);
        }
        let sha1 = Ok::<_, String>(HashFunction::Sha1);
        let weak = judge_hash(sha1, Material::MessageDigest, context.now());
        let weak = weak.filter(|_| over_sha1).map(|kind| context.finding(kind));
        // The signer may use SHA-1 too.
        let weak = weak.filter(|finding| !report.findings.contains(finding));
        report.findings.extend(weak);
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

    /// Whether its `/ByteRange` covers a revision of the file, all but the `/Contents`, and in it
    /// its dictionary, whose object is at `offset`.
    fn covers_its_revision(&self, file: &[u8], offset: Option<usize>) -> bool {
        let Ok([before, after]) = self.byte_range() else {
            return false;
        };
        let left_out = file.get(before.end..after.start);
        before.start == 0
            && offset.is_some_and(|offset| offset < before.end)
            && left_out.and_then(pdf::hex_string).as_deref() == Some(self.contents())
            && pdf::ends_revision(&file[..after.end])
    }
}

/// The report of a CMS that nobody signs.
fn unsigned(summary: SignatureSummary, context: &Context<'_>) -> SignatureReport {
    let mut findings = vec![
        context.finding(FindingKind::NoSigningCertificateFound),
        context.finding(FindingKind::NoCertificateChainFound),
    ];
    findings.extend(acceptance(&summary, context));
    SignatureReport {
        summary,
        findings,
        content_time_stamps: Vec::new(),
        signature_time_stamps: Vec::new(),
        countersignatures: Vec::new(),
    }
}
