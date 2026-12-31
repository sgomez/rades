//! Augmentation to B-T (O-11): a signature time stamp on one signature of a signature file.

use std::time::Duration;

use der::DateTime;
use rand_core::CryptoRng;

use super::{AsicError, Container, SignatureKind, Target, names};
use crate::cades::{self, SignerPath};
use crate::time_stamp::{TimeStampRequest, TimeStampToken};
use crate::xades::{self, Canonicalization, Signature};
use crate::{DigestAlgorithm, Error, ObjectIdentifier};

/// The signature to stamp, found in its file.
enum Stamped<'a> {
    Cades(&'a [u8], SignerPath),
    Xades(xades::Document, SignerPath),
}

impl Container {
    /// The request to time-stamp the signature `target` of the signature file `file`, under
    /// `policy` if given; the nonce comes from `rng`.
    ///
    /// A XAdES time stamp covers the `ds:SignatureValue` with exclusive C14N.
    ///
    /// # Errors
    /// Those of [`Container::add_signature_time_stamp`] that do not depend on the token.
    pub fn signature_time_stamp_request(
        &self,
        file: &str,
        target: &Target,
        algorithm: DigestAlgorithm,
        policy: Option<ObjectIdentifier>,
        rng: &mut impl CryptoRng,
    ) -> Result<TimeStampRequest, Error> {
        match self.stamped(file, target)? {
            Stamped::Cades(bytes, path) => {
                cades::signature_time_stamp_request(bytes, &path, algorithm, policy, rng)
            }
            Stamped::Xades(document, path) => document.signature_time_stamp_request(
                &path,
                Canonicalization::Exclusive,
                algorithm,
                policy,
                rng,
            ),
        }
    }

    /// Adds a signature time stamp with `token` to the signature `target` of `file`, which raises
    /// it to B-T, and returns the whole container.
    ///
    /// Only `file` and `mimetype` are written again, dated with the token's time; every other
    /// entry and the archive comment are copied byte for byte. To stamp every signature, loop
    /// over [`Container::signature_files`].
    ///
    /// # Errors
    /// - [`AsicError::UnknownSignatureFile`] if the container has no signature file `file`.
    /// - [`AsicError::WrongTarget`] if `target` is not of its format, or it is a time stamp or
    ///   an `ASiCManifest`.
    /// - [`AsicError::UnknownSignature`] if no XAdES signature of `file` has the `Id`, and
    ///   [`AsicError::UnknownSigner`] if no CAdES signer of `file` has the signature value.
    /// - [`AsicError::Covered`] if a signature or time stamp covers `file`, or a `mimetype`
    ///   that is not the ETSI media type.
    /// - Those of [`cades::add_signature_time_stamp`] or
    ///   [`xades::Document::add_signature_time_stamp`].
    pub fn add_signature_time_stamp(
        &self,
        file: &str,
        target: &Target,
        token: &TimeStampToken,
    ) -> Result<Vec<u8>, Error> {
        let stamped = match self.stamped(file, target)? {
            Stamped::Cades(bytes, path) => cades::add_signature_time_stamp(bytes, &path, token)?,
            Stamped::Xades(document, path) => {
                document.add_signature_time_stamp(&path, Canonicalization::Exclusive, token)?
            }
        };
        let time = DateTime::from_unix_duration(Duration::from_secs(token.time().as_secs()))?;
        let mut container = self.clone();
        container.put(file, stamped);
        container.write(time)
    }

    fn stamped<'a>(&'a self, file: &str, target: &'a Target) -> Result<Stamped<'a>, Error> {
        let entry = self
            .entry(file)
            .filter(|e| names::kind(&e.name).is_some())
            .ok_or_else(|| AsicError::UnknownSignatureFile {
                name: file.to_owned(),
            })?;
        let stamped = match (names::kind(file), target) {
            (Some(SignatureKind::Cades), Target::Cades(value)) => {
                let decoded = cades::decode(&entry.content)?;
                let path =
                    signer_of(decoded.signers(), value, None).ok_or(AsicError::UnknownSigner)?;
                Stamped::Cades(&entry.content, path)
            }
            (Some(SignatureKind::Xades), Target::Xades(id)) => {
                let document = xades::Document::open(&entry.content)?;
                let path = path_of(document.signatures(), id, None)
                    .ok_or_else(|| AsicError::UnknownSignature { id: id.clone() })?;
                Stamped::Xades(document, path)
            }
            _ => {
                return Err(AsicError::WrongTarget {
                    name: file.to_owned(),
                }
                .into());
            }
        };
        self.check_rewrite(file)?;
        Ok(stamped)
    }
}

/// Where the signer with signature value `value` is among `signers`, those of the signer at
/// `parent`.
fn signer_of(
    signers: &[cades::Signer],
    value: &[u8],
    parent: Option<&SignerPath>,
) -> Option<SignerPath> {
    signers.iter().enumerate().find_map(|(i, signer)| {
        let path = match parent {
            Some(parent) => parent.clone().countersignature(i),
            None => SignerPath::signer(i),
        };
        if signer.signature_value() == value {
            Some(path)
        } else {
            signer_of(signer.countersignatures(), value, Some(&path))
        }
    })
}

/// Where the signature with `Id` `id` is among `signatures`, those of the signature at `parent`.
fn path_of(signatures: &[Signature], id: &str, parent: Option<&SignerPath>) -> Option<SignerPath> {
    signatures.iter().enumerate().find_map(|(i, signature)| {
        let path = match parent {
            Some(parent) => parent.clone().countersignature(i),
            None => SignerPath::signer(i),
        };
        if signature.id() == Some(id) {
            Some(path)
        } else {
            path_of(signature.countersignatures(), id, Some(&path))
        }
    })
}
