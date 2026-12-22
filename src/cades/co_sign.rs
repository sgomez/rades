//! Adding a signer to a finished signature (EN 319 122-1, section 4.4).

use super::decode::decode_to_extend;
use super::rewrite::Rewrite;
use super::{Content, Options, PendingSignature, Profile, Signer, build};
use crate::{Certificate, DigestAlgorithm, Error, SignatureAlgorithm, SigningTime};

/// Phase 1 of a co-signature: a CAdES B-B over the content of `signature`, added to it as one
/// more independent signer.
///
/// The signature may come from another program and be in BER. Any bytes after it are dropped.
/// [`PendingSignature::complete`] returns all of it in DER, so its signers may come in another
/// order. What the earlier signers signed, their signature values and their unsigned attributes do
/// not change.
///
/// An attached signature already has the content, so `content` may be `None`; if given, it must
/// be the same. A detached one needs it, and stays detached whichever [`Content`] is given.
///
/// # What is not checked
/// The content must have the `message-digest` of every earlier signer, but rades cannot tell, and
/// co-signs unchecked, when:
/// - only a digest is given and that signer digested with another algorithm;
/// - that signer digested with an algorithm rades does not sign with, such as SHA-224;
/// - that signer has no signed attributes, so its signature covers the content itself.
///
/// Nor are the earlier signature values verified.
///
/// # Errors
/// - Those of [`decode`](super::decode()), and [`Error::RejectedDigestAlgorithm`] if a signer uses
///   MD5.
/// - [`Error::ArchiveTimeStamp`] if it has an archive time stamp.
/// - [`Error::MissingContent`] if it is detached and `content` is `None`.
/// - [`Error::ContentMismatch`] if the content is not the one embedded or an earlier signer's.
/// - Those of [`sign`](super::sign()).
pub fn co_sign(
    signature: &[u8],
    content: Option<Content<'_>>,
    certificate: &Certificate,
    algorithm: SignatureAlgorithm,
    signing_time: SigningTime,
    options: &Options,
) -> Result<PendingSignature, Error> {
    let decoded = decode_to_extend(signature)?;
    let signed_data = Rewrite::open(signature)?;
    let signed = match (decoded.content(), content) {
        (Some(embedded), given) => {
            if given.is_some_and(|given| !is_content(given, embedded)) {
                return Err(Error::ContentMismatch);
            }
            Content::Attached(embedded)
        }
        (None, given) => given.ok_or(Error::MissingContent)?,
    };
    let pending = build(
        Profile::Cades,
        signed_data,
        signed,
        certificate,
        algorithm,
        signing_time,
        &options.certificates,
        Some(options),
    )?;
    if contradicts(signed, decoded.signers()) {
        return Err(Error::ContentMismatch);
    }
    Ok(pending)
}

fn is_content(given: Content<'_>, embedded: &[u8]) -> bool {
    match given {
        Content::Detached(bytes) | Content::Attached(bytes) => bytes == embedded,
        Content::Digest { algorithm, digest } => algorithm.digest(embedded) == digest,
    }
}

/// Whether the `message-digest` of any signer is known not to be that of the content.
fn contradicts(content: Content<'_>, signers: &[Signer]) -> bool {
    let known = DigestAlgorithm::ALL
        .into_iter()
        .chain([DigestAlgorithm::Sha1]);
    known.into_iter().any(|algorithm| {
        let mut digests = signers
            .iter()
            .filter(|signer| signer.digest_algorithm().oid() == algorithm.oid())
            .filter_map(Signer::message_digest)
            .peekable();
        if digests.peek().is_none() {
            return false;
        }
        let expected = match content {
            Content::Detached(bytes) | Content::Attached(bytes) => algorithm.digest(bytes),
            Content::Digest {
                algorithm: given,
                digest,
            } if given == algorithm => digest.to_vec(),
            Content::Digest { .. } => return false,
        };
        digests.any(|digest| digest != expected)
    })
}
