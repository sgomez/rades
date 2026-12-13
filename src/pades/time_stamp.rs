//! Both routes to B-T: the signature time stamp and the document time stamp.

use rand_core::CryptoRng;

use super::{Document, SignatureField, SignedField};
use crate::cades::{self, SignerPath};
use crate::pdf::{Dict, Gap, Object, PdfError, Update, fill};
use crate::time_stamp::{TimeStampError, TimeStampRequest, TimeStampToken};
use crate::{DigestAlgorithm, Error, ObjectIdentifier};

/// A revision with a document time stamp, waiting for its token.
#[derive(Debug)]
pub struct PendingDocumentTimeStamp {
    gap: Gap,
}

impl Document<'_> {
    /// Phase 1 of a document time stamp with these bytes reserved for its token.
    ///
    /// # Errors
    /// [`Error::Pdf`] if there is no signature to raise to B-T.
    pub fn document_time_stamp(&self, reserved: usize) -> Result<PendingDocumentTimeStamp, Error> {
        if !self.signed().any(|s| !s.is_time_stamp()) {
            return Err(PdfError::Forbidden("there is no signature to time-stamp").into());
        }
        let mut update = Update::new(&self.pdf);
        let (field, _) = self.create_field(&mut update, None)?;
        let stamp = update.reserve();
        update.edit(field, |f| f.set("V", Object::Ref(stamp)))?;
        let dict = Dict::default()
            .with("Type", Object::name("DocTimeStamp"))
            .with("Filter", Object::name("Adobe.PPKLite"))
            .with("SubFilter", Object::name("ETSI.RFC3161"));
        update.put_signature(stamp, dict, reserved);
        Ok(PendingDocumentTimeStamp {
            gap: update.finish()?,
        })
    }

    /// The request to time-stamp the signature value of the field `name`.
    ///
    /// # Errors
    /// [`Error::Pdf`] if the signature cannot take it, as in [`Self::add_signature_time_stamp`].
    pub fn signature_time_stamp_request(
        &self,
        name: &str,
        algorithm: DigestAlgorithm,
        policy: Option<ObjectIdentifier>,
        rng: &mut impl CryptoRng,
    ) -> Result<TimeStampRequest, Error> {
        let signed = self.open_to_time_stamp(name)?;
        let cms = signed.cms().ok_or(PdfError::Missing("signature"))?;
        cades::signature_time_stamp_request(cms, &SignerPath::signer(0), algorithm, policy, rng)
    }

    /// Adds a signature time stamp to the finished signature of the field `name`.
    ///
    /// # Errors
    /// [`PdfError::Forbidden`] if a later signature covers it, [`PdfError::NoRoom`] if the token
    /// does not fit.
    pub fn add_signature_time_stamp(
        &self,
        name: &str,
        token: &TimeStampToken,
    ) -> Result<Vec<u8>, Error> {
        let signed = self.open_to_time_stamp(name)?;
        let cms = signed.cms().ok_or(PdfError::Missing("signature"))?;
        let stamped = cades::add_signature_time_stamp(cms, &SignerPath::signer(0), token)?;
        let hole = signed
            .hole(self.pdf.bytes)
            .ok_or(PdfError::Missing("/ByteRange"))?;
        let mut bytes = self.pdf.bytes.to_vec();
        fill(&mut bytes, &hole, &stamped)?;
        Ok(bytes)
    }

    /// The signature of a field that no later one covers.
    fn open_to_time_stamp(&self, name: &str) -> Result<&SignedField, Error> {
        let field = self.fields.iter().find(|f| f.name() == name);
        let signed = field
            .and_then(SignatureField::signed)
            .filter(|s| !s.is_time_stamp())
            .ok_or_else(|| PdfError::NoField(name.to_owned()))?;
        if self
            .fields
            .iter()
            .filter(|f| f.name() != name)
            .filter_map(SignatureField::signed)
            .any(|s| s.end() >= signed.end())
        {
            return Err(PdfError::Forbidden("a later signature covers this one").into());
        }
        Ok(signed)
    }
}

impl PendingDocumentTimeStamp {
    /// The request to send to the TSA.
    ///
    /// # Errors
    /// [`Error::Encoding`] if it cannot be encoded.
    pub fn request(
        &self,
        algorithm: DigestAlgorithm,
        policy: Option<ObjectIdentifier>,
        rng: &mut impl CryptoRng,
    ) -> Result<TimeStampRequest, Error> {
        TimeStampRequest::new(algorithm, &self.gap.digest(algorithm), policy, rng)
    }

    /// The whole PDF with the token.
    ///
    /// # Errors
    /// [`TimeStampError::ImprintMismatch`] if the token covers something else, and
    /// [`PdfError::NoRoom`] if it does not fit.
    pub fn complete(self, token: &TimeStampToken) -> Result<Vec<u8>, Error> {
        let imprint = token.imprint();
        let algorithm = DigestAlgorithm::ALL
            .into_iter()
            .find(|a| a.oid() == imprint.algorithm());
        if algorithm.map(|a| self.gap.digest(a)).as_deref() != Some(imprint.digest()) {
            return Err(TimeStampError::ImprintMismatch.into());
        }
        Ok(self.gap.fill(token.as_bytes())?)
    }
}
