//! Augmentation to B-T (O-11): a signature time stamp added to one signer of a signature file.

use rand_core::CryptoRng;

use super::{AsicError, Container, SignatureKind};
use crate::cades::{self, SignerPath};
use crate::time_stamp::{TimeStampRequest, TimeStampToken};
use crate::xades::{self, Canonicalization};
use crate::{DigestAlgorithm, Error, ObjectIdentifier};

impl Container {
    /// The request to time-stamp the signer at `signer` of the signature file `file`, a path in
    /// the signer tree of its CAdES or XAdES signature, under `policy` if given.
    ///
    /// XAdES time stamps cover the `ds:SignatureValue` with exclusive C14N.
    ///
    /// # Errors
    /// - [`AsicError::UnknownSignatureFile`] or [`AsicError::WrongSignatureFile`] if `file` is
    ///   not a CAdES or XAdES signature file of the container.
    /// - Those of [`cades::signature_time_stamp_request`] or
    ///   [`xades::Document::signature_time_stamp_request`].
    pub fn signature_time_stamp_request(
        &self,
        file: &str,
        signer: &SignerPath,
        algorithm: DigestAlgorithm,
        policy: Option<ObjectIdentifier>,
        rng: &mut impl CryptoRng,
    ) -> Result<TimeStampRequest, Error> {
        let (kind, bytes) = self.signature(file)?;
        match kind {
            SignatureKind::Cades => {
                cades::signature_time_stamp_request(bytes, signer, algorithm, policy, rng)
            }
            _ => xades::Document::open(bytes)?.signature_time_stamp_request(
                signer,
                Canonicalization::Exclusive,
                algorithm,
                policy,
                rng,
            ),
        }
    }

    /// Adds a signature time stamp with `token` to the signer at `signer` of `file`, which
    /// raises it to B-T, and returns the whole container; every other entry is copied.
    ///
    /// # Errors
    /// Those of [`Container::signature_time_stamp_request`], of
    /// [`cades::add_signature_time_stamp`] or [`xades::Document::add_signature_time_stamp`].
    pub fn add_signature_time_stamp(
        &self,
        file: &str,
        signer: &SignerPath,
        token: &TimeStampToken,
    ) -> Result<Vec<u8>, Error> {
        let (kind, bytes) = self.signature(file)?;
        let stamped = match kind {
            SignatureKind::Cades => cades::add_signature_time_stamp(bytes, signer, token)?,
            _ => xades::Document::open(bytes)?.add_signature_time_stamp(
                signer,
                Canonicalization::Exclusive,
                token,
            )?,
        };
        let time = self.entry(file).and_then(crate::zip::Entry::written_at);
        let mut container = self.clone();
        container.put(file, stamped);
        container.write(time)
    }

    fn signature(&self, file: &str) -> Result<(SignatureKind, &[u8]), Error> {
        let kind = self.signature_file(file)?.kind();
        if !matches!(kind, SignatureKind::Cades | SignatureKind::Xades) {
            return Err(AsicError::WrongSignatureFile {
                name: file.to_owned(),
            }
            .into());
        }
        Ok((kind, self.file_of(file, kind)?))
    }
}
