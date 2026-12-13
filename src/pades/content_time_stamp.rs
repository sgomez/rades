//! The `content-time-stamp` of a signature: a token over the bytes of its `/ByteRange`.

use rand_core::CryptoRng;

use super::PendingSignature;
use crate::pdf::PdfError;
use crate::time_stamp::{TimeStampRequest, TimeStampToken};
use crate::{DigestAlgorithm, Error, ObjectIdentifier};

impl PendingSignature {
    /// The request to time-stamp the bytes the signature will cover, under `policy` if given.
    ///
    /// [`TimeStampRequest::check`] turns the TSA's response into the token for
    /// [`PendingSignature::content_time_stamp`].
    ///
    /// # Errors
    /// [`Error::InvalidTimeStampRequest`] if the request cannot be built.
    pub fn content_time_stamp_request(
        &self,
        algorithm: DigestAlgorithm,
        policy: Option<ObjectIdentifier>,
        rng: &mut impl CryptoRng,
    ) -> Result<TimeStampRequest, Error> {
        TimeStampRequest::new(algorithm, &self.revision.digest(algorithm), policy, rng)
    }

    /// Adds a `content-time-stamp` signed attribute, which changes the data to sign. The token
    /// may use another digest than the signature's. A second token replaces the first.
    ///
    /// The token has to fit in the space the signature reserved, which
    /// [`Options::time_stamp_allowance`](super::Options::time_stamp_allowance) widens, and it
    /// leaves less for a signature time stamp. rades never changes route by itself.
    ///
    /// # Errors
    /// - [`Error::ContentTimeStampMismatch`] if the token is not over the bytes of the
    ///   `/ByteRange`.
    /// - [`Error::Pdf`] with [`PdfError::NotEnoughSpace`] if the signature with the token does not
    ///   fit.
    pub fn content_time_stamp(mut self, token: &TimeStampToken) -> Result<Self, Error> {
        let imprint = token.imprint();
        let algorithm = DigestAlgorithm::ALL
            .into_iter()
            .find(|algorithm| algorithm.oid() == imprint.algorithm())
            .ok_or(Error::ContentTimeStampMismatch)?;
        if self.revision.digest(algorithm) != imprint.digest() {
            return Err(Error::ContentTimeStampMismatch);
        }
        let options = self
            .rebuild
            .options
            .clone()
            .content_time_stamp(token.clone());
        let rebuild = super::sign::Rebuild {
            options,
            ..self.rebuild
        };
        let digest = rebuild.algorithm.digest_algorithm();
        let cms = rebuild.cms(&self.revision.digest(digest))?;
        let (needed, reserved) = (cms.max_len()?, self.revision.capacity());
        if needed > reserved {
            return Err(PdfError::NotEnoughSpace { needed, reserved }.into());
        }
        self.cms = cms;
        self.rebuild = rebuild;
        Ok(self)
    }
}
