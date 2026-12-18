//! The `AllDataObjectsTimeStamp` of a signature: a token over what its references yield.

use rand_core::CryptoRng;

use super::PendingSignature;
use crate::time_stamp::{TimeStampRequest, TimeStampToken};
use crate::{DigestAlgorithm, Error, ObjectIdentifier};

impl PendingSignature {
    /// What a content time stamp covers: the output of every reference but the signed properties'.
    ///
    /// `None` if a signed object is known by its digest alone, and for countersignatures.
    #[must_use]
    pub fn content_time_stamp_data(&self) -> Option<Vec<u8>> {
        let [part] = self.parts.as_slice() else {
            return None;
        };
        part.draft
            .references
            .iter()
            .map(|reference| reference.output.as_deref())
            .chain(part.key_info.as_deref().map(Some))
            .collect::<Option<Vec<_>>>()
            .map(|outputs| outputs.concat())
    }

    /// The request to time-stamp what the references yield, under `policy` if given.
    ///
    /// [`TimeStampRequest::check`] turns the TSA's response into the token for
    /// [`PendingSignature::content_time_stamp`].
    ///
    /// # Errors
    /// - [`Error::NoContentToTimeStamp`] if a signed object is known by its digest alone, or the
    ///   signatures are countersignatures.
    /// - [`Error::DigestLength`] if the request cannot be built.
    pub fn content_time_stamp_request(
        &self,
        algorithm: DigestAlgorithm,
        policy: Option<ObjectIdentifier>,
        rng: &mut impl CryptoRng,
    ) -> Result<TimeStampRequest, Error> {
        let data = self
            .content_time_stamp_data()
            .ok_or(Error::NoContentToTimeStamp)?;
        TimeStampRequest::new(algorithm, &algorithm.digest(&data), policy, rng)
    }

    /// Adds an `AllDataObjectsTimeStamp`, which changes the data to sign. The token may use
    /// another digest than the signature's. A second token replaces the first.
    ///
    /// # Errors
    /// - [`Error::NoContentToTimeStamp`] if a signed object is known by its digest alone, or the
    ///   signatures are countersignatures.
    /// - [`Error::ContentTimeStampMismatch`] if the token is not over what the references yield.
    pub fn content_time_stamp(self, token: &TimeStampToken) -> Result<Self, Error> {
        let data = self
            .content_time_stamp_data()
            .ok_or(Error::NoContentToTimeStamp)?;
        check(token, &data)?;
        let Some(part) = self.parts.into_iter().next() else {
            return Err(Error::NoContentToTimeStamp);
        };
        let mut draft = part.draft;
        draft.content_time_stamp = Some(token.to_der()?);
        draft.pending()
    }
}

/// Whether `token` is over `data`, in whichever digest it names.
pub(super) fn check(token: &TimeStampToken, data: &[u8]) -> Result<(), Error> {
    let imprint = token.imprint();
    let algorithm = DigestAlgorithm::ALL
        .into_iter()
        .find(|algorithm| algorithm.oid() == imprint.algorithm())
        .ok_or(Error::ContentTimeStampMismatch)?;
    if algorithm.digest(data) == imprint.digest() {
        Ok(())
    } else {
        Err(Error::ContentTimeStampMismatch)
    }
}
