//! Signing in two phases, each signature in a revision of its own.

use rand_core::CryptoRng;

use super::Document;
use super::inspect::Lock;
use crate::cades::{self, Certificates};
use crate::pdf::{Dict, Gap, Id, Object, PdfError, Update};
use crate::time_stamp::{TimeStampError, TimeStampRequest, TimeStampToken};
use crate::{
    Certificate, CommitmentTypeIndication, DataToSign, DigestAlgorithm, Error, ExplicitPolicy,
    ObjectIdentifier, SignatureAlgorithm, SignatureValue, SignerAttributesV2, SigningTime,
};

/// What a certified document still allows (`/P` of `DocMDP`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Certification {
    /// Nothing but document time stamps.
    NoChanges,
    /// Filling forms and signing.
    FormFilling,
    /// Annotating too.
    Annotations,
}

/// PAdES options beyond the signature algorithm and time.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct Options {
    cades: cades::Options,
    reason: Option<String>,
    location: Option<String>,
    contact_info: Option<String>,
    name: Option<String>,
    field: Option<String>,
    existing: bool,
    certification: Option<Certification>,
    allowance: usize,
    excludes_reason: bool,
}

macro_rules! text_options {
    ($($name:ident: $doc:literal),*) => {$(
        #[doc = $doc]
        #[must_use]
        pub fn $name(mut self, text: impl Into<String>) -> Self {
            self.$name = Some(text.into());
            self
        }
    )*};
}

impl Options {
    text_options! {
        reason: "Why the signer signs; refused next to a policy or a commitment type.",
        location: "Where the signer signs.",
        contact_info: "How to reach the signer.",
        name: "The signer's name."
    }

    /// Signs the empty field with this full name.
    #[must_use]
    pub fn existing_field(mut self, name: impl Into<String>) -> Self {
        self.field = Some(name.into());
        self.existing = true;
        self
    }

    /// Creates the field with this name.
    #[must_use]
    pub fn new_field(mut self, name: impl Into<String>) -> Self {
        self.field = Some(name.into());
        self.existing = false;
        self
    }

    /// Certifies the document.
    #[must_use]
    pub fn certification(mut self, certification: Certification) -> Self {
        self.certification = Some(certification);
        self
    }

    /// Reserves these bytes for time stamps on top of what the B-B needs.
    #[must_use]
    pub fn time_stamp_allowance(mut self, bytes: usize) -> Self {
        self.allowance = bytes;
        self
    }

    /// Adds the `signature-policy-identifier` signed attribute.
    #[must_use]
    pub fn signature_policy(mut self, policy: ExplicitPolicy) -> Self {
        self.cades = self.cades.signature_policy(policy);
        self.excludes_reason = true;
        self
    }

    /// Adds the `commitment-type-indication` signed attribute.
    #[must_use]
    pub fn commitment_type(mut self, indication: CommitmentTypeIndication) -> Self {
        self.cades = self.cades.commitment_type(indication);
        self.excludes_reason = true;
        self
    }

    /// Adds the `signer-attributes-v2` signed attribute.
    #[must_use]
    pub fn signer_attributes(mut self, attributes: SignerAttributesV2) -> Self {
        self.cades = self.cades.signer_attributes(attributes);
        self
    }

    /// Embeds these certificates next to the signer's.
    #[must_use]
    pub fn chain(mut self, chain: Vec<Certificate>) -> Self {
        self.cades = self.cades.certificates(Certificates::Chain(chain));
        self
    }
}

/// Phase 1 done: a revision with its space reserved, waiting for the signature value.
#[derive(Debug)]
pub struct PendingSignature {
    gap: Gap,
    certificate: Certificate,
    algorithm: SignatureAlgorithm,
    options: cades::Options,
    cms: cades::PendingSignature,
}

impl Document<'_> {
    /// Phase 1 of a PAdES B-B.
    ///
    /// # Errors
    /// [`Error::Pdf`] if the document or the field does not allow the signature, and those of
    /// [`cades::sign`] for the certificate, the algorithm and the attributes.
    pub fn sign(
        &self,
        certificate: &Certificate,
        algorithm: SignatureAlgorithm,
        signing_time: SigningTime,
        options: &Options,
    ) -> Result<PendingSignature, Error> {
        if options.reason.is_some() && options.excludes_reason {
            return Err(PdfError::Forbidden(
                "a reason cannot go with a policy or a commitment type",
            )
            .into());
        }
        let blank = vec![0; algorithm.digest_algorithm().output_len()];
        let reserved = cades::sign_pdf(&blank, certificate, algorithm, &options.cades)?
            .max_len()?
            + options.allowance;
        let mut dict = Dict::default()
            .with("Type", Object::name("Sig"))
            .with("Filter", Object::name("Adobe.PPKLite"))
            .with("SubFilter", Object::name("ETSI.CAdES.detached"))
            .with("M", Object::text(&signing_time.to_pdf()));
        for (key, value) in [
            ("Reason", &options.reason),
            ("Location", &options.location),
            ("ContactInfo", &options.contact_info),
            ("Name", &options.name),
        ] {
            if let Some(value) = value {
                dict.set(key, Object::text(value));
            }
        }
        let gap = self.reserve(dict, reserved, options)?;
        let digest = gap.digest(algorithm.digest_algorithm());
        Ok(PendingSignature {
            cms: cades::sign_pdf(&digest, certificate, algorithm, &options.cades)?,
            gap,
            certificate: certificate.clone(),
            algorithm,
            options: options.cades.clone(),
        })
    }

    fn reserve(&self, mut dict: Dict, reserved: usize, options: &Options) -> Result<Gap, Error> {
        let mut update = Update::new(&self.pdf);
        let (catalog, _) = self.pdf.catalog()?;
        let (field, lock) = self.field(&mut update, options)?;
        self.check_permissions(&field.1, options)?;
        let mut references = Vec::new();
        let signature = update.reserve();
        if let Some(certification) = options.certification {
            let p = match certification {
                Certification::NoChanges => 1,
                Certification::FormFilling => 2,
                Certification::Annotations => 3,
            };
            let params = Dict::default()
                .with("Type", Object::name("TransformParams"))
                .with("P", Object::Int(p))
                .with("V", Object::name("1.2"));
            references.push(reference("DocMDP", params));
            let perms = Dict::default().with("DocMDP", Object::Ref(signature));
            update.edit(catalog, |c| c.set("Perms", Object::Dict(perms)))?;
        }
        if let Some(lock) = lock {
            let mut params = Dict::default()
                .with("Type", Object::name("TransformParams"))
                .with("V", Object::name("1.2"));
            for key in ["Action", "Fields"] {
                if let Some(value) = self.pdf.lookup(&lock, key)? {
                    params.set(key, value);
                }
            }
            let Object::Dict(reference) = reference("FieldMDP", params) else {
                unreachable!()
            };
            references.push(Object::Dict(reference.with("Data", Object::Ref(catalog))));
        }
        if !references.is_empty() {
            dict.set("Reference", Object::Array(references));
            dict.set("V", Object::Int(1));
        }
        update.edit(field.0, |f| f.set("V", Object::Ref(signature)))?;
        update.put_signature(signature, dict, reserved);
        Ok(update.finish()?)
    }

    /// The field to sign, created if need be, with its name and its lock.
    #[allow(clippy::type_complexity)]
    fn field(
        &self,
        update: &mut Update<'_, '_>,
        options: &Options,
    ) -> Result<((Id, String), Option<Dict>), Error> {
        if options.existing {
            let name = options.field.clone().unwrap_or_default();
            let field = self.fields.iter().find(|f| f.name == name);
            let field = field.ok_or_else(|| PdfError::NoField(name.clone()))?;
            if field.signed().is_some() {
                return Err(PdfError::FieldTaken(name).into());
            }
            if let Some(Object::Dict(seed)) = self.pdf.lookup(&field.dict, "SV")? {
                if seed.get("Ff").and_then(Object::as_int).unwrap_or(0) != 0 {
                    return Err(PdfError::Forbidden("the field has required seed values").into());
                }
            }
            let lock = match self.pdf.lookup(&field.dict, "Lock")? {
                Some(Object::Dict(lock)) => Some(lock),
                _ => None,
            };
            let id = field.id.ok_or(PdfError::Missing("indirect field"))?;
            self.mark_signed(update, None)?;
            return Ok(((id, name), lock));
        }
        let (id, name) = self.create_field(update, options.field.as_deref())?;
        Ok(((id, name), None))
    }

    /// Adds an invisible field to the form and to the first page.
    pub(super) fn create_field(
        &self,
        update: &mut Update<'_, '_>,
        name: Option<&str>,
    ) -> Result<(Id, String), Error> {
        let all = self.pdf.fields()?;
        let taken = |name: &str| {
            all.iter()
                .any(|f| f.name == name || f.name.starts_with(&format!("{name}.")))
        };
        let name = match name {
            Some(name) if taken(name) => return Err(PdfError::FieldTaken(name.to_owned()).into()),
            Some(name) => name.to_owned(),
            None => (1..=u32::MAX)
                .map(|n| format!("Signature{n}"))
                .find(|n| !taken(n))
                .unwrap_or_default(),
        };
        let page = self.pdf.first_page()?;
        let id = update.reserve();
        let field = Dict::default()
            .with("Type", Object::name("Annot"))
            .with("Subtype", Object::name("Widget"))
            .with("FT", Object::name("Sig"))
            .with("T", Object::text(&name))
            .with("F", Object::Int(132))
            .with("Rect", Object::Array(vec![Object::Int(0); 4]))
            .with("P", Object::Ref(page));
        update.put(id, Object::Dict(field));
        update.push(page, "Annots", Object::Ref(id))?;
        self.mark_signed(update, Some(id))?;
        Ok((id, name))
    }

    /// Sets `/SigFlags` and adds a field, if any, to the form.
    fn mark_signed(&self, update: &mut Update<'_, '_>, field: Option<Id>) -> Result<(), Error> {
        let (catalog, dict) = self.pdf.catalog()?;
        let form = if let Some(Object::Ref(form)) = dict.get("AcroForm") {
            *form
        } else {
            // A direct form is edited through a scratch object and put back.
            let scratch = update.reserve();
            let form = dict.get("AcroForm").cloned();
            update.put(
                scratch,
                form.unwrap_or_else(|| Object::Dict(Dict::default())),
            );
            update.edit(catalog, |c| c.set("AcroForm", Object::Ref(scratch)))?;
            scratch
        };
        update.edit(form, |f| f.set("SigFlags", Object::Int(3)))?;
        if let Some(field) = field {
            update.push(form, "Fields", Object::Ref(field))?;
        }
        Ok(())
    }

    fn check_permissions(&self, field: &str, options: &Options) -> Result<(), Error> {
        if options.certification.is_some() && self.signed().next().is_some() {
            return Err(PdfError::Forbidden("only the first signature can certify").into());
        }
        if self.signed().any(|s| s.doc_mdp == Some(1)) {
            return Err(PdfError::Forbidden("certified with no changes allowed").into());
        }
        if self.locks(field) {
            return Err(PdfError::Forbidden("an earlier signature locks the field").into());
        }
        Ok(())
    }

    fn locks(&self, field: &str) -> bool {
        self.signed()
            .flat_map(|s| &s.field_mdp)
            .any(|lock: &Lock| lock.covers(field))
    }
}

fn reference(method: &str, params: Dict) -> Object {
    Object::Dict(
        Dict::default()
            .with("Type", Object::name("SigRef"))
            .with("TransformMethod", Object::name(method))
            .with("TransformParams", Object::Dict(params)),
    )
}

impl PendingSignature {
    /// The data to sign.
    #[must_use]
    pub fn data_to_sign(&self) -> &[DataToSign] {
        self.cms.data_to_sign()
    }

    /// The bytes reserved for the signature.
    #[must_use]
    pub fn reserved(&self) -> usize {
        (self.gap.hole.len() - 2) / 2
    }

    /// The request of a content time stamp.
    ///
    /// # Errors
    /// [`Error::Encoding`] if it cannot be encoded.
    pub fn content_time_stamp_request(
        &self,
        algorithm: DigestAlgorithm,
        policy: Option<ObjectIdentifier>,
        rng: &mut impl CryptoRng,
    ) -> Result<TimeStampRequest, Error> {
        TimeStampRequest::new(algorithm, &self.gap.digest(algorithm), policy, rng)
    }

    /// Adds the content time stamp, which changes the data to sign.
    ///
    /// # Errors
    /// [`TimeStampError::ImprintMismatch`] if the token covers something else.
    pub fn with_content_time_stamp(mut self, token: TimeStampToken) -> Result<Self, Error> {
        let imprint = token.imprint();
        let algorithm = DigestAlgorithm::ALL
            .into_iter()
            .find(|a| a.oid() == imprint.algorithm());
        if algorithm.map(|a| self.gap.digest(a)).as_deref() != Some(imprint.digest()) {
            return Err(TimeStampError::ImprintMismatch.into());
        }
        self.options = self.options.content_time_stamp(token);
        let digest = self.gap.digest(self.algorithm.digest_algorithm());
        self.cms = cades::sign_pdf(&digest, &self.certificate, self.algorithm, &self.options)?;
        Ok(self)
    }

    /// Phase 2: the whole PDF with its signature.
    ///
    /// # Errors
    /// Those of [`cades::PendingSignature::complete`], and [`PdfError::NoRoom`] if a content time
    /// stamp took more than its allowance.
    pub fn complete(self, values: &[SignatureValue]) -> Result<Vec<u8>, Error> {
        Ok(self.gap.fill(&self.cms.complete(values)?)?)
    }
}
