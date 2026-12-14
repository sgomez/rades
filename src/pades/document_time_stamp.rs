//! Augmentation to B-T: a document time stamp in a revision of its own.

use rand_core::CryptoRng;

use super::new_field::Look;
use super::{
    Document, FieldSignature, SignatureContent, SignatureField, SignatureKind, extensions,
    new_field,
};
use crate::pdf::{Dict, Object, PdfError, Revision};
use crate::time_stamp::{TimeStampError, TimeStampRequest, TimeStampToken};
use crate::{DigestAlgorithm, Error};

/// Phase 1 done: the PDF with its new revision, waiting for the token of the TSA.
#[derive(Debug, Clone)]
pub struct PendingDocumentTimeStamp {
    revision: Revision,
    request: TimeStampRequest,
    algorithm: DigestAlgorithm,
    digest: Vec<u8>,
}

impl Document<'_> {
    /// Phase 1 of a document time stamp, which raises the signatures of the PDF to B-T whatever
    /// space they left: a new revision with an invisible field and `reserved` bytes for the token.
    ///
    /// Certification and locks do not stop it, but its field takes a name that no lock reaches if
    /// there is one. After a lock of all fields, or of all but some, DSS warns of any other new
    /// field, that of a time stamp included; the signatures stay valid.
    ///
    /// A PDF with validation data (see [`Document::has_validation_data`]) may be reported at a lower
    /// level by a validator once it has one, because the data no longer comes before the time stamp.
    ///
    /// An encrypted PDF gets the revision encrypted as the rest of the file, all but the
    /// `/Contents` of the stamp, with `rng` for the IVs of AES.
    ///
    /// # Errors
    /// - [`Error::Pdf`] with [`PdfError::NoSignature`] if the PDF has no signature: a document
    ///   time stamp or a field not filled yet is none.
    /// - [`Error::Pdf`] with [`PdfError::OperationNotPermitted`] if the PDF is encrypted, was not
    ///   opened with the password of its owner and its permissions do not allow signing in a new
    ///   field.
    /// - [`Error::Pdf`] with other errors if the form or the pages of the PDF are damaged.
    pub fn document_time_stamp(
        &self,
        algorithm: DigestAlgorithm,
        reserved: usize,
        rng: &mut impl CryptoRng,
    ) -> Result<PendingDocumentTimeStamp, Error> {
        self.check_new_field()?;
        let mut signatures = self.fields.iter().filter_map(SignatureField::signature);
        if !signatures.any(is_filled_signature) {
            return Err(PdfError::NoSignature.into());
        }
        let mut update = crate::pdf::Update::new(&self.pdf)?;
        update.keep_out_of(&self.kids);
        let stamp = update.new_id()?;
        let name = new_field::name(self, None)?;
        let look = Look::invisible(&update)?;
        new_field::add(&mut update, &name, stamp, look)?;
        extensions::declare(&mut update, self.pdf.version)?;
        let dict = Dict::default()
            .with("Type", Object::name("DocTimeStamp"))
            .with("Filter", Object::name("Adobe.PPKLite"))
            .with("SubFilter", Object::name("ETSI.RFC3161"));
        let revision = update.reserve(stamp, dict, reserved, rng)?;
        let digest = revision.digest(algorithm);
        let request = TimeStampRequest::new(algorithm, &digest, None, rng)?;
        Ok(PendingDocumentTimeStamp {
            revision,
            request,
            algorithm,
            digest,
        })
    }
}

fn is_filled_signature(signature: &FieldSignature) -> bool {
    signature.kind() != SignatureKind::DocumentTimeStamp
        && *signature.content() != SignatureContent::Unfilled
}

impl PendingDocumentTimeStamp {
    /// The request for the TSA; [`TimeStampRequest::check`] turns its response into the token for
    /// [`PendingDocumentTimeStamp::complete`].
    #[must_use]
    pub fn request(&self) -> &TimeStampRequest {
        &self.request
    }

    /// Phase 2: the whole PDF with the token in the reserved space.
    ///
    /// # Errors
    /// - [`TimeStampError::ImprintMismatch`] if the token covers other data.
    /// - [`Error::Pdf`] with [`PdfError::NotEnoughSpace`], with both sizes, if the token does not
    ///   fit. rades never changes route by itself.
    pub fn complete(self, token: &TimeStampToken) -> Result<Vec<u8>, Error> {
        let imprint = token.imprint();
        if imprint.algorithm() != self.algorithm.oid() || imprint.digest() != self.digest {
            return Err(TimeStampError::ImprintMismatch.into());
        }
        Ok(self.revision.fill(&token.to_der()?)?)
    }
}
