//! The AGE 1.9 recipe: v1 properties under the AGE policy 1.9, outside baseline (ADR-0005).

use super::{Canonicalization, CountersignatureForm, Document, EnvelopedForm, Options};
use super::{PendingSignature, objects::check_mime_type};
use crate::cades::SignerPath;
use crate::{
    Certificate, CommitmentTypeIndication, DigestAlgorithm, Error, SignatureAlgorithm,
    SignerAttributesV2, SignerLocation, SigningTime,
};

/// What the AGE 1.9 recipe signs; enveloping and externally detached are refused, never
/// switched to another packaging.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AgePackaging<'a> {
    /// The whole document, in the form given.
    Enveloped(EnvelopedForm),
    /// The element whose `xml:id` or `id` attribute has this value.
    InternallyDetached(&'a str),
    /// Refused with [`Error::AgePackaging`].
    Enveloping,
    /// Refused with [`Error::AgePackaging`].
    Detached,
}

/// Options of the AGE 1.9 recipe, which always signs under [`ExplicitPolicy::age_v1_9`] with
/// `SigningCertificate`, `SignerRole` and `SignatureProductionPlace` in their v1 form.
///
/// No other policy and no V2 property can be expressed. The rest is as in [`Options`].
///
/// [`ExplicitPolicy::age_v1_9`]: crate::ExplicitPolicy::age_v1_9
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgeOptions(Options);

impl Default for AgeOptions {
    fn default() -> Self {
        Self(Options::age())
    }
}

impl AgeOptions {
    /// As [`Options::signature_canonicalization`].
    #[must_use]
    pub fn signature_canonicalization(self, canonicalization: Canonicalization) -> Self {
        Self(self.0.signature_canonicalization(canonicalization))
    }

    /// As [`Options::content_canonicalization`].
    #[must_use]
    pub fn content_canonicalization(self, canonicalization: Canonicalization) -> Self {
        Self(self.0.content_canonicalization(canonicalization))
    }

    /// Where the signer signs, written as the v1 `SignatureProductionPlace`: the locality as
    /// `City` and the country as `CountryName`; a postal address is refused when signing.
    #[must_use]
    pub fn production_place(self, location: SignerLocation) -> Self {
        Self(self.0.production_place(location))
    }

    /// The signer's claimed roles, written as the v1 `SignerRole`.
    #[must_use]
    pub fn signer_attributes(self, attributes: SignerAttributesV2) -> Self {
        Self(self.0.signer_attributes(attributes))
    }

    /// As [`Options::commitment_type`].
    #[must_use]
    pub fn commitment_type(self, indication: CommitmentTypeIndication) -> Self {
        Self(self.0.commitment_type(indication))
    }

    /// As [`Options::commitment_type_for_objects`].
    #[must_use]
    pub fn commitment_type_for_objects(
        self,
        indication: CommitmentTypeIndication,
        positions: impl IntoIterator<Item = usize>,
    ) -> Self {
        Self(self.0.commitment_type_for_objects(indication, positions))
    }

    /// As [`Options::sign_key_info`].
    #[must_use]
    pub fn sign_key_info(self, sign: bool) -> Self {
        Self(self.0.sign_key_info(sign))
    }

    /// As [`Options::legacy_digests`].
    #[must_use]
    pub fn legacy_digests(self, digests: impl IntoIterator<Item = DigestAlgorithm>) -> Self {
        Self(self.0.legacy_digests(digests))
    }

    /// As [`Options::insertion_point`].
    #[must_use]
    pub fn insertion_point(self, id: impl Into<String>) -> Self {
        Self(self.0.insertion_point(id))
    }
}

impl Document {
    /// Phase 1 of a signature under the AGE 1.9 recipe, which `@firma`'s validators accept: as
    /// [`Document::sign_enveloped`] or [`Document::sign_internally_detached`], with the
    /// properties of [`AgeOptions`].
    ///
    /// It is not a baseline signature: EN 319 132-1 forbids the v1 properties in a new one. Use
    /// it where a validator demands the AGE policy 1.9, since `VALIDe` rejects
    /// `SigningCertificateV2` under it; elsewhere, sign baseline, which also takes that policy
    /// through [`Options::signature_policy`].
    ///
    /// # Errors
    /// - [`Error::AgePackaging`] for [`AgePackaging::Enveloping`] and [`AgePackaging::Detached`].
    /// - [`Error::AgePostalAddress`] if the production place has a postal address.
    /// - The errors of [`Document::sign_enveloped`] or [`Document::sign_internally_detached`].
    pub fn sign_age(
        &self,
        packaging: AgePackaging<'_>,
        mime_type: &str,
        certificate: &Certificate,
        algorithm: SignatureAlgorithm,
        signing_time: SigningTime,
        options: &AgeOptions,
    ) -> Result<PendingSignature, Error> {
        check_mime_type(mime_type)?;
        let options = &options.0;
        match packaging {
            AgePackaging::Enveloped(form) => self.sign_enveloped(
                form,
                mime_type,
                certificate,
                algorithm,
                signing_time,
                options,
            ),
            AgePackaging::InternallyDetached(target) => self.sign_internally_detached(
                target,
                mime_type,
                certificate,
                algorithm,
                signing_time,
                options,
            ),
            AgePackaging::Enveloping | AgePackaging::Detached => Err(Error::AgePackaging),
        }
    }

    /// Phase 1 of a co-signature under the AGE 1.9 recipe, as [`Document::co_sign_enveloped`] or
    /// [`Document::co_sign_internally_detached`]; the earlier signatures may follow either rule.
    ///
    /// # Errors
    /// [`Error::AgePackaging`] and [`Error::AgePostalAddress`] as [`Document::sign_age`], and the
    /// errors of [`Document::co_sign_enveloped`] or [`Document::co_sign_internally_detached`].
    pub fn co_sign_age(
        &self,
        packaging: AgePackaging<'_>,
        mime_type: &str,
        certificate: &Certificate,
        algorithm: SignatureAlgorithm,
        signing_time: SigningTime,
        options: &AgeOptions,
    ) -> Result<PendingSignature, Error> {
        check_mime_type(mime_type)?;
        let options = &options.0;
        match packaging {
            AgePackaging::Enveloped(form) => self.co_sign_enveloped(
                form,
                mime_type,
                certificate,
                algorithm,
                signing_time,
                options,
            ),
            AgePackaging::InternallyDetached(target) => self.co_sign_internally_detached(
                target,
                mime_type,
                certificate,
                algorithm,
                signing_time,
                options,
            ),
            AgePackaging::Enveloping | AgePackaging::Detached => Err(Error::AgePackaging),
        }
    }

    /// Phase 1 of countersignatures under the AGE 1.9 recipe, as [`Document::countersign`]; each
    /// has a `DataObjectFormat` of `text/xml` for the countersigned `ds:SignatureValue`, which
    /// the policy makes mandatory.
    ///
    /// # Errors
    /// [`Error::AgePostalAddress`] as [`Document::sign_age`], and the errors of
    /// [`Document::countersign`].
    pub fn countersign_age(
        &self,
        targets: &[SignerPath],
        form: CountersignatureForm,
        certificate: &Certificate,
        algorithm: SignatureAlgorithm,
        signing_time: SigningTime,
        options: &AgeOptions,
    ) -> Result<PendingSignature, Error> {
        self.countersign(
            targets,
            form,
            certificate,
            algorithm,
            signing_time,
            &options.0,
        )
    }
}
