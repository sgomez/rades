//! Augmentation to B-T (O-11): a `sigTst` over the `signature` string of a signature, appended to
//! that signature's `etsiU` in its mode (TS 119 182-1, section 5.3.4).

use base64ct::{Base64, Encoding as _};
use rand_core::CryptoRng;

use super::{Jws, Signature, countersign};
use crate::cades::SignerPath;
use crate::json::{array, base64url, object, string};
use crate::time_stamp::{TimeStampError, TimeStampRequest, TimeStampToken};
use crate::{DigestAlgorithm, Error, ObjectIdentifier};

impl Jws {
    /// The request to time-stamp the signature at `signature`, a path in the tree of
    /// [`Jws::signatures`] and [`Signature::countersignatures`], under `policy` if given.
    ///
    /// Its imprint is the digest of the `signature` string, the base64url of the signature value.
    /// `rng` gives the nonce. [`TimeStampRequest::check`] turns the TSA's response into the token
    /// for [`Jws::add_signature_time_stamp`].
    ///
    /// # Errors
    /// Those of [`Jws::add_signature_time_stamp`] that do not depend on the token.
    pub fn signature_time_stamp_request(
        &self,
        signature: &SignerPath,
        algorithm: DigestAlgorithm,
        policy: Option<ObjectIdentifier>,
        rng: &mut impl CryptoRng,
    ) -> Result<TimeStampRequest, Error> {
        let target = self.sound_target(signature)?;
        let covered = base64url(target.signature_value());
        TimeStampRequest::new(
            algorithm,
            &algorithm.digest(covered.as_bytes()),
            policy,
            rng,
        )
    }

    /// Adds a `sigTst` with `token` to the signature at `signature`, which raises a B-B signature
    /// to B-T, and returns the whole JWS.
    ///
    /// The signature may come from another program and may already have time stamps. The
    /// component is appended to its `etsiU`, in the mode the components there are written, clear
    /// or base64url, and a compact JWS becomes flattened to carry it; nothing else changes but the
    /// component that holds a time-stamped countersignature, written again around it. Each
    /// signature has its own time stamp: none stamps them all.
    ///
    /// # What is not checked
    /// B-T needs a time before the signing certificate expired or was revoked; rades does not
    /// check it, nor anything [`TimeStampRequest::check`] does not.
    ///
    /// # Errors
    /// - [`Error::SignerNotFound`] if the tree has no signature at that path.
    /// - [`Error::DefectiveSignature`] or [`Error::HttpHeadersSigD`] if the target, or a signature
    ///   on its path, has a defect or an `HttpHeaders` `sigD`; `signature` is the position of the
    ///   signature at the top of the path.
    /// - [`TimeStampError::ImprintMismatch`] if the token covers something else.
    pub fn add_signature_time_stamp(
        &self,
        signature: &SignerPath,
        token: &TimeStampToken,
    ) -> Result<Vec<u8>, Error> {
        let target = self.sound_target(signature)?;
        let covered = base64url(target.signature_value());
        if !token.imprint().covers(covered.as_bytes()) {
            return Err(TimeStampError::ImprintMismatch.into());
        }
        let entry = object([("val", string(&Base64::encode_string(&token.to_der()?)))]);
        let container = object([("tstTokens", array([entry]))]);
        let component = object([("sigTst", container)]);
        countersign::insert(&self.source, signature, &component)
    }

    /// The signature at `path`, once it and those above it are known to be ones rades builds on.
    pub(super) fn sound_target(&self, path: &SignerPath) -> Result<&Signature, Error> {
        let target = path.find_in(&self.signatures, Signature::countersignatures)?;
        let mut node = &self.signatures[path.signer];
        super::co_sign::sound(path.signer, node)?;
        for &nested in &path.countersignatures {
            node = &node.countersignatures()[nested];
            super::co_sign::sound(path.signer, node)?;
        }
        Ok(target)
    }
}
