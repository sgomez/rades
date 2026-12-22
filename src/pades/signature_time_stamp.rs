//! Augmentation to B-T: the time stamp of a signature value, in the space already reserved.

use std::ops::Range;

use rand_core::CryptoRng;

use super::{Document, SignatureContent, SignatureField, SignatureKind};
use crate::ber::Element;
use crate::cades::{self, SignerPath};
use crate::pdf::{PdfError, Revision, reserved_space};
use crate::time_stamp::{TimeStampRequest, TimeStampToken};
use crate::{DigestAlgorithm, Error, ObjectIdentifier};

/// The CMS of a signature that can change, without what follows it, and the space it is in.
struct Target<'d> {
    cms: &'d [u8],
    space: Range<usize>,
}

impl Document<'_> {
    /// The request to time-stamp the value of the signature in the field with this full name,
    /// under `policy` if given.
    ///
    /// [`TimeStampRequest::check`] turns the TSA's response into the token for
    /// [`Document::add_signature_time_stamp`].
    ///
    /// # Errors
    /// Those of [`Document::add_signature_time_stamp`] that do not depend on the token.
    pub fn signature_time_stamp_request(
        &self,
        field: &str,
        algorithm: DigestAlgorithm,
        policy: Option<ObjectIdentifier>,
        rng: &mut impl CryptoRng,
    ) -> Result<TimeStampRequest, Error> {
        let target = self.time_stamp_target(field)?;
        cades::signature_time_stamp_request(
            target.cms,
            &SignerPath::signer(0),
            algorithm,
            policy,
            rng,
        )
    }

    /// Adds a time stamp to the signature in the field with this full name, which raises a PAdES
    /// B-B to B-T, and returns the whole PDF.
    ///
    /// The token goes in the space the signature reserved, so there is no new revision and no other
    /// byte changes; anything after the CMS in that space is dropped.
    /// [`Options::time_stamp_allowance`](super::Options::time_stamp_allowance) reserves it. An encrypted PDF needs no password beyond the one it was opened with, since the
    /// `/Contents` is in clear. The signature may have been made by another program, if it left enough space,
    /// and may already have time stamps. An `adbe.*` signature takes one too, but it is not PAdES
    /// baseline.
    ///
    /// # What is not checked
    /// B-T needs a time before the signing certificate expired or was revoked; rades does not check
    /// it, nor anything [`TimeStampRequest::check`] does not.
    ///
    /// # Errors
    /// - [`Error::Pdf`] with [`PdfError::FieldNotFound`], [`PdfError::NotASignatureField`],
    ///   [`PdfError::FieldNotSigned`] or [`PdfError::NotCmsSignature`] if the field holds no
    ///   signature to time-stamp; with [`PdfError::SignatureCovered`] if another signature or
    ///   document time stamp covers it; with [`PdfError::InvalidEntry`] if its `/ByteRange` does not
    ///   leave out just its `/Contents`, or that does not have exactly one signer; and with
    ///   [`PdfError::NotEnoughSpace`] if the signature with the token does not fit.
    /// - [`Error::Pdf`] with [`PdfError::OperationNotPermitted`] if the PDF is encrypted, was not
    ///   opened with the password of its owner and its permissions do not allow signing an existing
    ///   field.
    /// - [`Error::MalformedSignature`] if the signature cannot be decoded.
    /// - [`Error::ArchiveTimeStamp`] if it has an archive time stamp.
    /// - [`TimeStampError::ImprintMismatch`](crate::time_stamp::TimeStampError::ImprintMismatch) if
    ///   the token covers another signature value.
    pub fn add_signature_time_stamp(
        &self,
        field: &str,
        token: &TimeStampToken,
    ) -> Result<Vec<u8>, Error> {
        let target = self.time_stamp_target(field)?;
        let cms = cades::add_signature_time_stamp(target.cms, &SignerPath::signer(0), token)?;
        let pdf = Revision::signed(&self.pdf, target.space).fill(&cms)?;
        // A later revision may have written the signature again, so the space is not in use.
        let stamped = self.reopen(&pdf)?;
        let signature = stamped.named_field(field)?.signature();
        if !signature.is_some_and(|signature| signature.contents().starts_with(&cms)) {
            return Err(PdfError::InvalidEntry("/Contents").into());
        }
        Ok(pdf)
    }

    fn time_stamp_target(&self, name: &str) -> Result<Target<'_>, Error> {
        self.check_existing_field()?;
        let field = self.named_field(name)?;
        let not_signed = || PdfError::FieldNotSigned(name.to_owned());
        let signature = field.signature().ok_or_else(not_signed)?;
        match signature.content() {
            SignatureContent::Unfilled => return Err(not_signed().into()),
            _ if signature.kind() != SignatureKind::Signature => {
                return Err(PdfError::NotCmsSignature(name.to_owned()).into());
            }
            SignatureContent::Raw { reason } => {
                return Err(Error::MalformedSignature(reason.clone()));
            }
            SignatureContent::Cms(cms) if cms.signers().len() != 1 => {
                return Err(PdfError::InvalidEntry("/Contents").into());
            }
            _ => {}
        }
        let ranges = signature.byte_range().map_err(Clone::clone)?;
        let space = reserved_space(&self.pdf, ranges, signature.contents())?;
        if let Some(by) = self.covering(field, &space) {
            let (field, by) = (name.to_owned(), by.name().to_owned());
            return Err(PdfError::SignatureCovered { field, by }.into());
        }
        let cms = Element::first(signature.contents())
            .map_err(|error| Error::MalformedSignature(error.to_string()))?
            .raw();
        Ok(Target { cms, space })
    }

    /// Another signed field that covers some byte of `space`, or may: its `/ByteRange` is unusable.
    fn covering(&self, field: &SignatureField, space: &Range<usize>) -> Option<&SignatureField> {
        let overlaps = |range: &Range<usize>| range.start < space.end && space.start < range.end;
        self.fields.iter().find(|other| {
            !std::ptr::eq(*other, field)
                && other.signature().is_some_and(|signature| {
                    signature
                        .byte_range()
                        .map_or(true, |ranges| ranges.iter().any(overlaps))
                })
        })
    }
}
