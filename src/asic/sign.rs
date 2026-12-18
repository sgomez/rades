//! Signing in two phases: the inner signature's data to sign, then the container rewritten with
//! its signature file.

use super::{AsicError, Container, Form, names};
use crate::cades::{self, Content, SignerPath};
use crate::{Certificate, DataToSign, Error, SignatureAlgorithm, SignatureValue, SigningTime};

/// The MIME type of a data object whose container does not give one.
const UNKNOWN_MIME_TYPE: &str = "application/octet-stream";

/// A signature inside a signature file of a container.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Target {
    /// A signer of a CAdES signature file.
    Cades(SignerPath),
}

#[derive(Debug, Clone)]
enum Inner {
    Cades(Box<cades::PendingSignature>),
}

/// Phase 1 done: the inner signature's data to sign, and the container it goes into.
#[derive(Debug, Clone)]
pub struct PendingSignature {
    container: Container,
    file: &'static str,
    inner: Inner,
    signing_time: SigningTime,
}

impl PendingSignature {
    /// The data to sign, one signature value each.
    #[must_use]
    pub fn data_to_sign(&self) -> &[DataToSign] {
        match &self.inner {
            Inner::Cades(pending) => pending.data_to_sign(),
        }
    }

    /// Phase 2: the whole container with the signature file written, and where the new
    /// signature is in it.
    ///
    /// The entries are dated with the signing time, so the same inputs give the same bytes.
    ///
    /// # Errors
    /// Those of the inner `complete`, and [`ZipError::NameTooLong`](super::ZipError::NameTooLong).
    pub fn complete(mut self, values: &[SignatureValue]) -> Result<(Vec<u8>, Target), Error> {
        let (signature, target) = match self.inner {
            Inner::Cades(pending) => (
                (*pending).complete(values)?,
                Target::Cades(SignerPath::signer(0)),
            ),
        };
        self.container.put(self.file, signature);
        Ok((self.container.write(self.signing_time)?, target))
    }
}

impl Container {
    /// Phase 1 of the CAdES B-B of an unsigned ASiC-S, in `META-INF/signature.p7s`.
    ///
    /// `options` are those of [`cades::sign`]; the container makes the signature detached over
    /// its data object, with the data object's MIME type in `mime-type`.
    ///
    /// # Errors
    /// - [`AsicError::WrongForm`] in an ASiC-E, and [`AsicError::AlreadySigned`] if the ASiC-S
    ///   has a signature file.
    /// - [`AsicError::NotOneDataObject`] if it does not hold one data object.
    /// - [`AsicError::MimeTypeMismatch`] if `options` give another MIME type.
    /// - Those of [`cades::sign`].
    pub fn sign_cades(
        &self,
        certificate: &Certificate,
        algorithm: SignatureAlgorithm,
        signing_time: SigningTime,
        options: &cades::Options,
    ) -> Result<PendingSignature, Error> {
        if self.form != Form::Simple {
            return Err(AsicError::WrongForm {
                operation: "a cades signature of an asic-e",
            }
            .into());
        }
        if !self.signature_files().is_empty() {
            return Err(AsicError::AlreadySigned.into());
        }
        let [data_object] = self.data_object_entries().collect::<Vec<_>>()[..] else {
            return Err(AsicError::NotOneDataObject.into());
        };
        let mime_type = match (
            self.media_types.get(&data_object.name),
            options.chosen_mime_type(),
        ) {
            (Some(known), Some(chosen)) if !known.eq_ignore_ascii_case(chosen) => {
                return Err(AsicError::MimeTypeMismatch {
                    options: chosen.to_owned(),
                    data_object: known.clone(),
                }
                .into());
            }
            (Some(known), _) => known.as_str(),
            (None, chosen) => chosen.unwrap_or(UNKNOWN_MIME_TYPE),
        };
        let inner = cades::sign(
            Content::Detached(&data_object.content),
            certificate,
            algorithm,
            signing_time,
            &options.clone().mime_type(mime_type),
        )?;
        Ok(PendingSignature {
            container: self.clone(),
            file: names::CADES_S,
            inner: Inner::Cades(Box::new(inner)),
            signing_time,
        })
    }
}
