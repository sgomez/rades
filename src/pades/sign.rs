//! Signing a PDF in two phases, each signature in a revision of its own.

use super::{Document, Options, extensions, new_field};
use crate::cades::{self, Content, Profile};
use crate::pdf::{Dict, Object, PdfError, Revision, Update, encode_text};
use crate::{Certificate, DataToSign, Error, SignatureAlgorithm, SignatureValue, SigningTime};

/// Phase 1 done: the PDF with its new revision, waiting for the signature value.
#[derive(Debug, Clone)]
pub struct PendingSignature {
    revision: Revision,
    cms: cades::PendingSignature,
}

impl Document<'_> {
    /// Phase 1 of a PAdES B-B in a new invisible signature field.
    ///
    /// The signature goes in a revision of its own, after the bytes of the PDF, which stay as they
    /// are. The pending signature owns a copy of the whole file, which becomes the signed PDF, so
    /// signing takes about twice the size of the PDF in memory.
    ///
    /// A PDF 1.7 file gets Adobe's extension level 8 in its catalog, unless it declares `/ADBE` or
    /// `/ESIC`; the version is never raised. A PDF 2.0 file is signed under the 1.7 rules, and no
    /// level is claimed for it.
    ///
    /// rades does not check what the signer sees. A PDF can be prepared to show something else once
    /// it is signed (a shadow attack): guarding against that is up to the caller.
    ///
    /// # Errors
    /// - [`Error::AlgorithmMismatch`] if `algorithm` does not fit the certificate's key, and
    ///   [`Error::UnsupportedCurve`] if the key is on another curve than those rades supports.
    /// - [`Error::Pdf`] with [`PdfError::FieldNameInUse`] or [`PdfError::InvalidFieldName`] if the
    ///   field cannot take the name given, with [`PdfError::UnsignableXrefStream`] if the PDF ends in
    ///   a cross-reference stream or is a hybrid, and with other errors if the form or the pages of the PDF
    ///   are damaged.
    pub fn sign(
        &self,
        certificate: &Certificate,
        algorithm: SignatureAlgorithm,
        signing_time: SigningTime,
        options: &Options,
    ) -> Result<PendingSignature, Error> {
        if options.reason.is_some() && options.has_policy_or_commitment {
            return Err(PdfError::ReasonWithPolicyOrCommitment.into());
        }
        let digest_algorithm = algorithm.digest_algorithm();
        let cms = |digest: &[u8]| {
            let content = Content::Digest {
                algorithm: digest_algorithm,
                digest,
            };
            let options = &options.cades;
            cades::sign_with_profile(
                Profile::Pdf,
                content,
                certificate,
                algorithm,
                signing_time,
                options,
            )
        };
        // Its length does not depend on the digest, which needs the space already laid out.
        let reserved = cms(&vec![0; digest_algorithm.output_len()])?.max_len()?;
        let revision = self.reserve(signing_time, reserved, options)?;
        let cms = cms(&revision.digest(digest_algorithm))?;
        Ok(PendingSignature { revision, cms })
    }

    fn reserve(
        &self,
        signing_time: SigningTime,
        reserved: usize,
        options: &Options,
    ) -> Result<Revision, PdfError> {
        let name = new_field::name(&self.names, options.field.as_deref())?;
        let mut update = Update::new(&self.pdf)?;
        let signature = update.new_id()?;
        new_field::add(&mut update, &name, signature)?;
        extensions::declare(&mut update, self.pdf.version)?;
        let date = signing_time.to_pdf_date().into_bytes();
        let mut dict = Dict::default()
            .with("Type", Object::name("Sig"))
            .with("Filter", Object::name("Adobe.PPKLite"))
            .with("SubFilter", Object::name("ETSI.CAdES.detached"))
            .with("M", Object::Str(date));
        let texts = [
            ("Reason", &options.reason),
            ("Location", &options.location),
            ("ContactInfo", &options.contact_info),
            ("Name", &options.name),
        ];
        for (key, text) in texts {
            if let Some(text) = text {
                dict.set(key, Object::Str(encode_text(text)));
            }
        }
        update.reserve(signature, &dict, reserved)
    }
}

impl PendingSignature {
    /// The data to sign, one signature value each.
    #[must_use]
    pub fn data_to_sign(&self) -> &[DataToSign] {
        self.cms.data_to_sign()
    }

    /// Phase 2: the whole PDF, signed, with the signature values matched by position.
    ///
    /// # Errors
    /// [`Error::SignatureValueCount`], [`Error::SignatureValueLength`] or
    /// [`Error::InvalidEcdsaSignature`] if a value has the wrong shape.
    pub fn complete(self, values: &[SignatureValue]) -> Result<Vec<u8>, Error> {
        Ok(self.revision.fill(&self.cms.complete(values)?)?)
    }
}
