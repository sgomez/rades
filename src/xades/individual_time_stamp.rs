//! The `IndividualDataObjectsTimeStamp`s of a signature: tokens over the objects the caller names.

use std::fmt::Write as _;

use base64ct::{Base64, Encoding};
use rand_core::CryptoRng;

use super::signature::Draft;
use super::{PendingSignature, content_time_stamp, uri};
use crate::time_stamp::{TimeStampRequest, TimeStampToken};
use crate::{DigestAlgorithm, Error, ObjectIdentifier};

impl PendingSignature {
    /// What an individual time stamp over the signed objects at `positions` covers: the output of
    /// their references, in the order given.
    ///
    /// The positions are zero-based among the objects given to the signer; an enveloped signature
    /// and a `ds:Manifest` have one. The signed `ds:KeyInfo` is never one.
    ///
    /// # Errors
    /// - [`Error::NoObjectsToTimeStamp`] if no position is given.
    /// - [`Error::TimeStampObjectOutOfRange`] or [`Error::TimeStampObjectRepeated`] if a position
    ///   names no object, or names one twice.
    /// - [`Error::NoContentToTimeStamp`] if an object named is known by its digest alone, or the
    ///   signatures are countersignatures.
    pub fn individual_time_stamp_data(&self, positions: &[usize]) -> Result<Vec<u8>, Error> {
        let [part] = self.parts.as_slice() else {
            return Err(Error::NoContentToTimeStamp);
        };
        let references = &part.draft.references;
        if positions.is_empty() {
            return Err(Error::NoObjectsToTimeStamp);
        }
        if references
            .iter()
            .any(|r| r.kind == Some(uri::COUNTERSIGNED))
        {
            return Err(Error::NoContentToTimeStamp);
        }
        let mut data = Vec::new();
        for (i, &position) in positions.iter().enumerate() {
            let reference = references
                .get(position)
                .ok_or(Error::TimeStampObjectOutOfRange {
                    position,
                    objects: references.len(),
                })?;
            if positions[..i].contains(&position) {
                return Err(Error::TimeStampObjectRepeated { position });
            }
            data.extend_from_slice(
                reference
                    .output
                    .as_deref()
                    .ok_or(Error::NoContentToTimeStamp)?,
            );
        }
        Ok(data)
    }

    /// The request to time-stamp the signed objects at `positions`, under `policy` if given.
    ///
    /// [`TimeStampRequest::check`] turns the TSA's response into the token for
    /// [`PendingSignature::individual_time_stamp`].
    ///
    /// # Errors
    /// Those of [`individual_time_stamp_data`](Self::individual_time_stamp_data), and
    /// [`Error::DigestLength`] if the request cannot be built.
    pub fn individual_time_stamp_request(
        &self,
        positions: &[usize],
        algorithm: DigestAlgorithm,
        policy: Option<ObjectIdentifier>,
        rng: &mut impl CryptoRng,
    ) -> Result<TimeStampRequest, Error> {
        let data = self.individual_time_stamp_data(positions)?;
        TimeStampRequest::new(algorithm, &algorithm.digest(&data), policy, rng)
    }

    /// Adds an `IndividualDataObjectsTimeStamp` over the signed objects at `positions`, which
    /// changes the data to sign. The token may use another digest than the signature's. Each call
    /// adds one more; they go after the `AllDataObjectsTimeStamp`, in the order added.
    ///
    /// # Errors
    /// Those of [`individual_time_stamp_data`](Self::individual_time_stamp_data), and
    /// [`Error::ContentTimeStampMismatch`] if the token is not over what those objects yield.
    pub fn individual_time_stamp(
        self,
        positions: &[usize],
        token: &TimeStampToken,
    ) -> Result<Self, Error> {
        content_time_stamp::check(token, &self.individual_time_stamp_data(positions)?)?;
        let Some(part) = self.parts.into_iter().next() else {
            return Err(Error::NoContentToTimeStamp);
        };
        let mut draft = part.draft;
        draft
            .individual_time_stamps
            .push((positions.to_vec(), token.to_der()?));
        draft.pending()
    }
}

impl Draft {
    /// The `IndividualDataObjectsTimeStamp` elements, in the order added.
    pub(super) fn individual_time_stamps(&self) -> Result<String, Error> {
        let mut out = String::new();
        for (n, (positions, token)) in self.individual_time_stamps.iter().enumerate() {
            let includes = positions.iter().fold(String::new(), |mut out, &position| {
                let _ = write!(
                    out,
                    "<xades:Include URI=\"#{}\" referencedData=\"true\"></xades:Include>",
                    self.reference_id(position)
                );
                out
            });
            let _ = write!(
                out,
                "<xades:IndividualDataObjectsTimeStamp Id=\"individual-time-stamp-{id}-{n}\">\
                 {includes}<ds:CanonicalizationMethod Algorithm=\"{}\"></ds:CanonicalizationMethod>\
                 <xades:EncapsulatedTimeStamp Id=\"individual-time-stamp-token-{id}-{n}\">{}\
                 </xades:EncapsulatedTimeStamp></xades:IndividualDataObjectsTimeStamp>",
                self.c14n()?.uri(),
                Base64::encode_string(token),
                id = self.id,
                n = n + 1
            );
        }
        Ok(out)
    }
}
