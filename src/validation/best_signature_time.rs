//! Best-signature-time (EN 319 102-1, section 5.5.4), and what of a signature is judged at it.

use std::time::Duration;

use super::verdict::passed;
use super::{InputContext, JudgedChain, TimeStampReport};
use crate::Certificate;

/// The earliest time at which a signature is known to have existed, since the Unix epoch, by what
/// proves it.
///
/// What the signature says of itself proves nothing: neither its claimed signing time nor its
/// content time stamps, which are from before it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum BestSignatureTime {
    /// The current time of the [`Context`](super::Context), since nothing proves an earlier one.
    Now(Duration),
    /// The `genTime` of a signature time stamp whose own verdict is
    /// [`TotalPassed`](super::Indication::TotalPassed).
    SignatureTimeStamp(Duration),
    /// The `genTime` of a document time stamp of a PDF, made after the signature over the bytes that
    /// hold it, whose own verdict is [`TotalPassed`](super::Indication::TotalPassed).
    DocumentTimeStamp(Duration),
    /// The time the caller vouches for with
    /// [`Context::existed_at`](super::Context::existed_at).
    Caller(Duration),
}

impl BestSignatureTime {
    /// The time, whatever proves it.
    #[must_use]
    pub fn time(self) -> Duration {
        match self {
            Self::Now(time)
            | Self::SignatureTimeStamp(time)
            | Self::DocumentTimeStamp(time)
            | Self::Caller(time) => time,
        }
    }

    /// That of a signature with these signature time stamps, in the PDF of `context` if it has one.
    pub(super) fn of(time_stamps: &[TimeStampReport], context: &InputContext<'_>) -> Self {
        let gen_time = TimeStampReport::gen_time;
        let stamps = passed(time_stamps.iter()).filter_map(gen_time);
        let of_document = context.document_time_stamps().iter().map(AsRef::as_ref);
        let of_document = passed(of_document).filter_map(gen_time);
        let proofs = stamps.map(Self::SignatureTimeStamp);
        let proofs = proofs.chain(of_document.map(Self::DocumentTimeStamp));
        let proofs = proofs.chain(context.existed_at.map(Self::Caller));
        proofs.fold(Self::Now(context.now), |best, proof| {
            if proof.time() < best.time() {
                proof
            } else {
                best
            }
        })
    }
}

/// The chain of the certificate of a signer that existed at `at`: `judged`, chosen for the current
/// time, unless another may pass then.
pub(super) fn chain_at(
    judged: JudgedChain,
    certificate: Option<&Certificate>,
    at: Duration,
    context: &InputContext<'_>,
) -> JudgedChain {
    if at == context.now() || judged.chain.is_none() || judged.kinds.is_empty() {
        return judged;
    }
    let other = context.signer_chain_at(certificate, at);
    // The time stamps and countersignatures may have left too little of the work limit.
    if other.chain.is_some() { other } else { judged }
}
