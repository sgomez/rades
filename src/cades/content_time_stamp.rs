//! Checking a content time stamp before signing it (EN 319 122-1, section 5.2.8).

use super::Content;
use crate::time_stamp::TimeStampToken;
use crate::{DigestAlgorithm, Error};

pub(super) fn check(token: &TimeStampToken, content: Content<'_>) -> Result<(), Error> {
    let imprint = token.imprint();
    let algorithm = DigestAlgorithm::ALL
        .into_iter()
        .find(|algorithm| algorithm.oid() == imprint.algorithm())
        .ok_or(Error::ContentTimeStampMismatch)?;
    let expected = match content {
        Content::Detached(bytes) | Content::Attached(bytes) => algorithm.digest(bytes),
        Content::Digest {
            algorithm: given,
            digest,
        } if given == algorithm => digest.to_vec(),
        Content::Digest {
            algorithm: given, ..
        } => {
            return Err(Error::ContentTimeStampNeedsContent {
                stamp: algorithm.to_string(),
                given,
            });
        }
    };
    if expected == imprint.digest() {
        Ok(())
    } else {
        Err(Error::ContentTimeStampMismatch)
    }
}
