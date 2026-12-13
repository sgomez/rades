//! Augmentation to B-T: the time stamp of a signature value (EN 319 122-1, section 5.3).

use der::Encode;
use rand_core::CryptoRng;

use super::rewrite::Rewrite;
use super::{decode, raw_attribute};
use crate::time_stamp::{TimeStampError, TimeStampRequest, TimeStampToken};
use crate::{DigestAlgorithm, Error, ObjectIdentifier};

pub(super) const ID_SIGNATURE_TIME_STAMP: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.14");

/// The request to time-stamp the signature value of the signer at position `signer` of
/// [`DecodedSignature::signers`](super::DecodedSignature::signers), under `policy` if given.
///
/// [`TimeStampRequest::check`] turns the TSA's response into the token for
/// [`add_signature_time_stamp`].
///
/// # Errors
/// - [`Error::MalformedSignature`] or [`Error::RejectedDigestAlgorithm`] if the signature does
///   not [decode](super::decode()).
/// - [`Error::ArchiveTimeStamp`] if it has an archive time stamp, so no token could be added.
/// - [`Error::SignerNotFound`] if it has no signer at that position.
pub fn signature_time_stamp_request(
    signature: &[u8],
    signer: usize,
    algorithm: DigestAlgorithm,
    policy: Option<ObjectIdentifier>,
    rng: &mut impl CryptoRng,
) -> Result<TimeStampRequest, Error> {
    let decoded = decode(signature)?;
    Rewrite::open(signature)?;
    let digest = algorithm.digest(decoded.signer(signer)?.signature_value());
    TimeStampRequest::new(algorithm, &digest, policy, rng)
}

/// Adds the `signature-time-stamp` unsigned attribute to the signer at position `signer` of
/// [`DecodedSignature::signers`](super::DecodedSignature::signers), which raises a B-B signer
/// to B-T. A signer may have several.
///
/// The signature may come from another program and be in BER. The result is DER, the token
/// included, so its signers may come in another order. What was signed, the certificates and the
/// unsigned attributes already there do not change.
///
/// # What is not checked
/// B-T needs a time before the signing certificate expired or was revoked; rades does not check
/// it, nor anything [`TimeStampRequest::check`] does not.
///
/// # Errors
/// - [`Error::MalformedSignature`] or [`Error::RejectedDigestAlgorithm`] if the signature does
///   not [decode](super::decode()).
/// - [`Error::ArchiveTimeStamp`] if it has an archive time stamp.
/// - [`Error::SignerNotFound`] if it has no signer at that position.
/// - [`TimeStampError::ImprintMismatch`] if the token covers another signature value.
pub fn add_signature_time_stamp(
    signature: &[u8],
    signer: usize,
    token: &TimeStampToken,
) -> Result<Vec<u8>, Error> {
    let decoded = decode(signature)?;
    let mut rewrite = Rewrite::open(signature)?;
    if !token
        .imprint()
        .covers(decoded.signer(signer)?.signature_value())
    {
        return Err(TimeStampError::ImprintMismatch.into());
    }
    let attribute = raw_attribute(ID_SIGNATURE_TIME_STAMP, &token.to_der()?)?;
    rewrite.add_unsigned_attribute(signer, attribute.to_der()?);
    rewrite.finish()
}
