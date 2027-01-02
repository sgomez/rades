//! Signing a PDF in two phases, each signature in a revision of its own.

use rand_core::CryptoRng;

use super::new_field::Look;
use super::options::FieldChoice;
use super::seed::Signature;
use super::{Document, Options, certification, extensions, new_field, reference};
use crate::cades::{self, Content, Profile};
use crate::pdf::{self, Dict, Object, PdfError, Revision, Update, encode_text};
use crate::{
    Certificate, DataToSign, DigestAlgorithm, Error, SignatureAlgorithm, SignatureValue,
    SigningTime,
};

/// Phase 1 done: the PDF with its new revision, waiting for the signature value.
#[derive(Debug, Clone)]
pub struct PendingSignature {
    pub(super) revision: Revision,
    pub(super) cms: cades::PendingSignature,
    pub(super) rebuild: Rebuild,
}

/// What phase 1 needs again to sign the same revision with another attribute.
#[derive(Debug, Clone)]
pub(super) struct Rebuild {
    pub(super) certificate: Certificate,
    pub(super) algorithm: SignatureAlgorithm,
    pub(super) signing_time: SigningTime,
    pub(super) options: cades::Options,
}

impl Rebuild {
    pub(super) fn cms(&self, digest: &[u8]) -> Result<cades::PendingSignature, Error> {
        let content = Content::Digest {
            algorithm: self.algorithm.digest_in("PAdES")?,
            digest,
        };
        cades::sign_with_profile(
            Profile::Pdf,
            content,
            &self.certificate,
            self.algorithm,
            self.signing_time,
            &self.options,
        )
    }
}

impl Document<'_> {
    /// Phase 1 of a PAdES B-B in a new signature field, or in the existing empty one that
    /// [`Options::field`] names.
    ///
    /// A new field is invisible unless [`Options::stamp`] says what to show.
    ///
    /// The signature goes in a revision of its own, after the bytes of the PDF, which stay as they
    /// are. The pending signature owns a copy of the whole file, which becomes the signed PDF, so
    /// signing takes about twice the size of the PDF in memory.
    ///
    /// A PDF 1.7 file gets Adobe's extension level 8 in its catalog, unless it declares `/ADBE` or
    /// `/ESIC`; the version is never raised. A PDF 2.0 file is signed under the 1.7 rules, and no
    /// level is claimed for it.
    ///
    /// [`Options::certify`] makes it the certification of the PDF. One that the PDF already has is
    /// respected, wherever it is: in `/Perms` or in the `/Reference` of any signature.
    ///
    /// The `/Lock` of the field that is signed goes to a `FieldMDP` reference of the signature. The
    /// locks of earlier signatures are respected, those of their `FieldMDP` and that of their field:
    /// a field they name stands for its children too.
    ///
    /// rades does not check what the signer sees. A PDF can be prepared to show something else once
    /// it is signed (a shadow attack): guarding against that is up to the caller.
    ///
    /// An encrypted PDF keeps its encryption, and the revision is encrypted with it, all but the
    /// `/Contents` of the signature. Whoever opened it without its owner's password signs as its
    /// permissions allow, see [`Document::permissions`].
    ///
    /// `rng` is the source of the randomness that AES needs for each string and stream of the
    /// revision. The same state of it and the same inputs give the same PDF. A PDF that is not
    /// encrypted draws nothing from it.
    ///
    /// # Errors
    /// - [`Error::AlgorithmMismatch`] if `algorithm` does not fit the certificate's key, and
    ///   [`Error::UnsupportedCurve`] if the key is on another curve than those rades supports.
    /// - [`Error::AlgorithmNotInFormat`] for Ed25519.
    /// - [`Error::SeveralCommitmentTypes`] if more than one commitment type is given.
    /// - [`Error::LegacyDigestAlgorithm`] for SHA-1 without [`Options::legacy_digests`].
    /// - [`Error::Pdf`] with [`PdfError::OperationNotPermitted`] if the PDF is encrypted, was not
    ///   opened with the password of its owner and its permissions do not allow the signature.
    /// - [`Error::Pdf`] with [`PdfError::CertifiedAgainstChanges`] or
    ///   [`PdfError::UnknownCertificationLevel`] if the certification of the PDF does not allow
    ///   another signature, and with [`PdfError::CertificationNotFirst`] if the PDF to certify has
    ///   a signature or a document time stamp.
    /// - [`Error::Pdf`] with [`PdfError::LockedAgainstChanges`] if the `/Lock` of a signed field
    ///   allows no other signature, and with [`PdfError::FieldLocked`] if an earlier signature locks
    ///   the field to sign or to create.
    /// - [`Error::Pdf`] with [`PdfError::FieldNameInUse`] or [`PdfError::InvalidFieldName`] if the
    ///   field cannot take the name given, with [`PdfError::FieldNotFound`],
    ///   [`PdfError::NotASignatureField`] or [`PdfError::FieldAlreadySigned`] if the field to sign
    ///   is not an empty signature field, with [`PdfError::SeedValueNotMet`] or
    ///   [`PdfError::SeedValueUnknown`] if it requires a seed value that the signature does not
    ///   meet or rades does not know, and with other errors if the form or the pages of the PDF
    ///   are damaged.
    /// - [`Error::Pdf`] with [`PdfError::NoStampPlace`], [`PdfError::PageNotFound`],
    ///   [`PdfError::RepeatedStampPage`], [`PdfError::EmptyStampBox`],
    ///   [`PdfError::FieldWithoutBox`], [`PdfError::EmptyStamp`], [`PdfError::InvalidFontSize`],
    ///   [`PdfError::CmykRubric`], [`PdfError::UnsupportedRubric`] or [`PdfError::DamagedRubric`] if
    ///   the stamp cannot be drawn, and with [`PdfError::AnnotationsForbidden`] if an earlier
    ///   signature forbids its copies.
    pub fn sign(
        &self,
        certificate: &Certificate,
        algorithm: SignatureAlgorithm,
        signing_time: SigningTime,
        options: &Options,
        rng: &mut impl CryptoRng,
    ) -> Result<PendingSignature, Error> {
        if options.reason.is_some() && options.has_policy_or_commitment {
            return Err(PdfError::ReasonWithPolicyOrCommitment.into());
        }
        let existing_field = matches!(options.field, FieldChoice::Existing(_));
        if existing_field {
            self.check_existing_field()?;
        } else {
            self.check_new_field()?;
        }
        self.check_certification(options.certification)?;
        self.check_lock_permissions()?;
        let stamp = options.stamp.as_ref();
        if stamp.is_some_and(|stamp| stamp.has_copies(existing_field)) {
            self.check_stamp_copies()?;
        }
        let digest_algorithm = algorithm.digest_in("PAdES")?;
        let rebuild = Rebuild {
            certificate: certificate.clone(),
            algorithm,
            signing_time,
            options: options.cades.clone(),
        };
        // Its length does not depend on the digest, which needs the space already laid out.
        let reserved = rebuild
            .cms(&vec![0; digest_algorithm.output_len()])?
            .max_len()?;
        let reserved = reserved.saturating_add(options.time_stamp_allowance);
        let revision = self.reserve(signing_time, reserved, digest_algorithm, options, rng)?;
        let cms = rebuild.cms(&revision.digest(digest_algorithm))?;
        Ok(PendingSignature {
            revision,
            cms,
            rebuild,
        })
    }

    fn reserve(
        &self,
        signing_time: SigningTime,
        reserved: usize,
        digest: DigestAlgorithm,
        options: &Options,
        rng: &mut impl CryptoRng,
    ) -> Result<Revision, PdfError> {
        let mut update = Update::new(&self.pdf)?;
        update.keep_out_of(&self.kids);
        let signature = update.new_id()?;
        let lock = match &options.field {
            FieldChoice::Existing(name) => {
                let seed = Signature {
                    digest,
                    reason: options.reason.as_deref(),
                    certification: options.certification,
                };
                let target = self.target(&update, name, Some(&seed))?;
                self.sign_existing(&mut update, target, signature, options.stamp.as_ref())?
            }
            choice => {
                let given = match choice {
                    FieldChoice::New(name) => Some(name.as_str()),
                    _ => None,
                };
                let name = new_field::name(self, given)?;
                self.check_locks(&name)?;
                let (look, copies) = match &options.stamp {
                    None => (Look::invisible(&update)?, Vec::new()),
                    Some(stamp) => {
                        let pages = pdf::pages(&self.pdf.reader(), &self.pdf.catalog)?;
                        update.split_shared_arrays(&pages)?;
                        let (drawn, copies) = stamp.draw(&mut update, &pages, None)?;
                        (drawn.into(), copies)
                    }
                };
                new_field::add(&mut update, &name, signature, look)?;
                new_field::add_copies(&mut update, copies)?;
                None
            }
        };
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
        let mut references = Vec::new();
        if let Some(level) = options.certification {
            references.push(certification::add(&mut update, signature, level)?);
        }
        if let Some(lock) = lock {
            references.push(lock.into_reference(update.catalog_id()?));
        }
        reference::add(&mut dict, references);
        update.reserve(signature, dict, reserved, rng)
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

impl crate::Pending for PendingSignature {
    type Output = Vec<u8>;

    fn data_to_sign(&self) -> &[DataToSign] {
        PendingSignature::data_to_sign(self)
    }

    fn complete(self, values: &[SignatureValue]) -> Result<Vec<u8>, Error> {
        PendingSignature::complete(self, values)
    }
}
