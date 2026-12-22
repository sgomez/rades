//! Augmentation to B-T: the time stamp of a signature value (EN 319 122-1, section 5.3).

use der::Encode;
use rand_core::CryptoRng;

use super::decode::decode_to_extend;
use super::rewrite::Rewrite;
use super::{SignerPath, raw_attribute};
use crate::cms::ID_SIGNATURE_TIME_STAMP;
use crate::time_stamp::{TimeStampError, TimeStampRequest, TimeStampToken};
use crate::{DigestAlgorithm, Error, ObjectIdentifier};

/// The request to time-stamp the signature value of `signer`, a path in the signer tree
/// [`decode`](super::decode()) returns for `signature`, under `policy` if given.
///
/// [`TimeStampRequest::check`] turns the TSA's response into the token for
/// [`add_signature_time_stamp`].
///
/// # Errors
/// - Those of [`decode`](super::decode()), and [`Error::RejectedDigestAlgorithm`] if a signer uses
///   MD5.
/// - [`Error::ArchiveTimeStamp`] if it has an archive time stamp, so no token could be added.
/// - [`Error::SignerNotFound`] if the tree has no signer at that path.
pub fn signature_time_stamp_request(
    signature: &[u8],
    signer: &SignerPath,
    algorithm: DigestAlgorithm,
    policy: Option<ObjectIdentifier>,
    rng: &mut impl CryptoRng,
) -> Result<TimeStampRequest, Error> {
    let decoded = decode_to_extend(signature)?;
    Rewrite::open(signature)?;
    let digest = algorithm.digest(signer.find(decoded.signers())?.signature_value());
    TimeStampRequest::new(algorithm, &digest, policy, rng)
}

/// Adds the `signature-time-stamp` unsigned attribute to `signer`, a path in the signer tree
/// [`decode`](super::decode()) returns for `signature`, which raises a B-B signer to B-T. A signer
/// may have several, and each signer has its own.
///
/// The signature may come from another program and be in BER. Any bytes after it are dropped. The
/// result is DER, the token included, so its signers may come in another order: decode it again
/// before naming another. What was signed, the certificates and the unsigned attributes already
/// there do not change, except that a time-stamped countersignature carries the new one.
///
/// # What is not checked
/// B-T needs a time before the signing certificate expired or was revoked; rades does not check
/// it, nor anything [`TimeStampRequest::check`] does not.
///
/// # Errors
/// - Those of [`decode`](super::decode()), and [`Error::RejectedDigestAlgorithm`] if a signer uses
///   MD5.
/// - [`Error::ArchiveTimeStamp`] if it has an archive time stamp.
/// - [`Error::SignerNotFound`] if the tree has no signer at that path.
/// - [`TimeStampError::ImprintMismatch`] if the token covers another signature value.
pub fn add_signature_time_stamp(
    signature: &[u8],
    signer: &SignerPath,
    token: &TimeStampToken,
) -> Result<Vec<u8>, Error> {
    let decoded = decode_to_extend(signature)?;
    let mut rewrite = Rewrite::open(signature)?;
    if !token
        .imprint()
        .covers(signer.find(decoded.signers())?.signature_value())
    {
        return Err(TimeStampError::ImprintMismatch.into());
    }
    let attribute = raw_attribute(ID_SIGNATURE_TIME_STAMP, &token.to_der()?)?.to_der()?;
    rewrite.add_unsigned_attributes(&[(signer, attribute)])?;
    rewrite.finish()
}
