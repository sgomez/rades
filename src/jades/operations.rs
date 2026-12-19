//! What rades adds to a JWS it opened: a co-signature, countersignatures and signature time
//! stamps (TS 119 182-1, sections 5.3 and 5.3.2).

use rand_core::CryptoRng;

use super::content::{Content, Kind};
use super::sign::{Finish, PendingSignature, draft};
use super::write::{self, digest_from_name};
use super::{Jws, Mechanism, Options, Signature, rewrite};
use crate::cades::SignerPath;
use crate::json::to_base64url;
use crate::time_stamp::{TimeStampError, TimeStampRequest, TimeStampToken};
use crate::{
    Certificate, DigestAlgorithm, Error, ObjectIdentifier, SignatureAlgorithm, SigningTime,
};

fn sound(signature: &Signature) -> Result<(), Error> {
    match signature.defects().first() {
        Some(defect) => Err(Error::JwsDefect(defect.clone())),
        None => Ok(()),
    }
}

impl Jws {
    fn signature_at(&self, path: &SignerPath) -> Result<&Signature, Error> {
        let signature = path.find_in(&self.signatures, Signature::countersignatures)?;
        sound(signature)?;
        Ok(signature)
    }

    /// Phase 1 of a B-B co-signature, a new last signature over the same content; the JWS
    /// becomes general.
    ///
    /// An attached payload is the JWS's own and `detached` is empty. A detached one is given
    /// again in `detached`: one data object without `sigD`, or one for each URI of the first
    /// signature's `sigD`, whose mechanism, URIs and content types the co-signature copies, and
    /// whose hashes the objects must match. `b64` has to be that of the JWS.
    ///
    /// # Errors
    /// - [`Error::JwsDefect`] if a signature breaks TS 119 182-1.
    /// - [`Error::B64Mismatch`] if the options' `b64` is not the JWS's.
    /// - [`Error::MissingContent`] or [`Error::DetachedContentCount`] if `detached` does not
    ///   give each data object, and [`Error::DetachedContentMismatch`] if one does not match
    ///   its hash.
    /// - [`Error::UnsupportedSigDMechanism`] for another `sigD` mechanism.
    /// - The errors of [`sign`](super::sign) about the certificate, the algorithm and the
    ///   options.
    pub fn co_sign(
        &self,
        detached: &[&[u8]],
        certificate: &Certificate,
        algorithm: SignatureAlgorithm,
        signing_time: SigningTime,
        options: &Options,
    ) -> Result<PendingSignature, Error> {
        for signature in &self.signatures {
            sound(signature)?;
        }
        let first = self.signatures.first().ok_or(Error::NoSignedObjects)?;
        let b64 = first.b64();
        if options.unencoded_payload == b64 {
            return Err(Error::B64Mismatch);
        }
        let kind = self.co_signed(first, detached, b64)?;
        let content = Content { b64, kind };
        let (part, data) = draft(&content, certificate, algorithm, signing_time, options)?;
        Ok(PendingSignature::new(
            vec![(part, data)],
            Finish::CoSign(self.bytes.clone()),
        ))
    }

    fn co_signed(&self, first: &Signature, detached: &[&[u8]], b64: bool) -> Result<Kind, Error> {
        let count = |expected: usize| {
            if detached.is_empty() {
                Err(Error::MissingContent)
            } else if detached.len() == expected {
                Ok(())
            } else {
                Err(Error::DetachedContentCount {
                    expected,
                    actual: detached.len(),
                })
            }
        };
        if let Some(payload) = &self.payload {
            if !detached.is_empty() {
                return Err(Error::DetachedContentCount {
                    expected: 0,
                    actual: detached.len(),
                });
            }
            return Ok(Kind::Attached(payload.clone()));
        }
        let Some(signed) = first.signed_data() else {
            count(1)?;
            return Ok(Kind::Detached(detached[0].to_vec()));
        };
        count(signed.uris().len())?;
        let objects: Vec<Vec<u8>> = detached.iter().map(|d| d.to_vec()).collect();
        match signed.mechanism() {
            Mechanism::ObjectIdByUri => {}
            Mechanism::ObjectIdByUriHash => {
                let digest = signed
                    .hash_algorithm()
                    .and_then(digest_from_name)
                    .ok_or(Error::UnsupportedSigDMechanism)?;
                let octets = |o: &[u8]| {
                    if b64 {
                        to_base64url(o).into_bytes()
                    } else {
                        o.to_vec()
                    }
                };
                let matches = objects.len() == signed.hashes().len()
                    && objects
                        .iter()
                        .zip(signed.hashes())
                        .all(|(o, hash)| digest.digest(&octets(o)) == *hash);
                if !matches {
                    return Err(Error::DetachedContentMismatch);
                }
            }
            _ => return Err(Error::UnsupportedSigDMechanism),
        }
        Ok(Kind::References {
            mechanism: signed.mechanism().clone(),
            uris: signed.uris().to_vec(),
            objects,
            content_types: (!signed.content_types().is_empty())
                .then(|| signed.content_types().to_vec()),
        })
    }

    /// Phase 1 of B-B countersignatures: one data to sign for each of `targets`, in that order,
    /// over the octets of the signature value of the signature it names.
    ///
    /// Targets are paths in the signer tree of [`Jws::signatures`], and may be countersignatures.
    /// Each is a `cSig` in the target's `etsiU`: a flattened JWS with its payload detached,
    /// base64url unless the target's `etsiU` is in clear. A compact JWS becomes flattened.
    ///
    /// # Errors
    /// - [`Error::NoCountersignatureTarget`] if `targets` is empty, and
    ///   [`Error::RepeatedCountersignatureTarget`] if it names a signature twice.
    /// - [`Error::SignerNotFound`] if the tree has no signature at a path, and
    ///   [`Error::JwsDefect`] if a target breaks TS 119 182-1.
    /// - [`Error::NoContentToTimeStamp`] with a content time stamp, and
    ///   [`Error::ContentTypeOnDetached`] with a content type.
    /// - The errors of [`sign`](super::sign) about the certificate, the algorithm and the
    ///   options.
    pub fn countersign(
        &self,
        targets: &[SignerPath],
        certificate: &Certificate,
        algorithm: SignatureAlgorithm,
        signing_time: SigningTime,
        options: &Options,
    ) -> Result<PendingSignature, Error> {
        if targets.is_empty() {
            return Err(Error::NoCountersignatureTarget);
        }
        if options.content_time_stamp.is_some() {
            return Err(Error::NoContentToTimeStamp);
        }
        let mut parts = Vec::with_capacity(targets.len());
        for (position, target) in targets.iter().enumerate() {
            if targets[..position].contains(target) {
                return Err(Error::RepeatedCountersignatureTarget);
            }
            let value = self.signature_at(target)?.signature_value().to_vec();
            let content = Content {
                b64: !options.unencoded_payload,
                kind: Kind::Detached(value),
            };
            parts.push(draft(
                &content,
                certificate,
                algorithm,
                signing_time,
                options,
            )?);
        }
        Ok(PendingSignature::new(
            parts,
            Finish::Countersign {
                jws: self.bytes.clone(),
                targets: targets.to_vec(),
            },
        ))
    }

    /// The request to time-stamp the signature at `signature`, a path in the signer tree of
    /// [`Jws::signatures`], under `policy` if given: over its signature value as the JWS writes
    /// it, in base64url.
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
        let covered = self.time_stamped(signature)?;
        TimeStampRequest::new(algorithm, &algorithm.digest(&covered), policy, rng)
    }

    /// Adds a `sigTst` with `token` last in the `etsiU` of the signature at `signature`, which
    /// raises a B-B signature to B-T, and returns the whole JWS; a compact one becomes
    /// flattened, and nothing already there changes.
    ///
    /// # What is not checked
    /// B-T needs a time before the signing certificate expired or was revoked; rades does not
    /// check it, nor anything [`TimeStampRequest::check`] does not.
    ///
    /// # Errors
    /// - [`Error::SignerNotFound`] if the signer tree has no signature at that path, and
    ///   [`Error::JwsDefect`] if it breaks TS 119 182-1.
    /// - [`TimeStampError::ImprintMismatch`] if the token covers something else.
    pub fn add_signature_time_stamp(
        &self,
        signature: &SignerPath,
        token: &TimeStampToken,
    ) -> Result<Vec<u8>, Error> {
        let covered = self.time_stamped(signature)?;
        if !token.imprint().covers(&covered) {
            return Err(TimeStampError::ImprintMismatch.into());
        }
        let stamp = write::time_stamp(&token.to_der()?);
        rewrite::add_component(&self.bytes, signature, "sigTst", &stamp)
    }

    fn time_stamped(&self, signature: &SignerPath) -> Result<Vec<u8>, Error> {
        let value = self.signature_at(signature)?.signature_value();
        Ok(to_base64url(value).into_bytes())
    }
}
