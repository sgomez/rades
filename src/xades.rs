//! `XAdES` signatures (EN 319 132-1) in XML documents (ADR-0004).
//!
//! `FacturaE` is a recipe, [`Document::sign_facturae`], and not an option of [`Options`]: its
//! policy fixes the packaging, the canonicalization and the signed `KeyInfo`, which no option may
//! then change.

mod age;
mod co_sign;
mod content_time_stamp;
mod countersign;
mod facturae;
mod individual_time_stamp;
mod internal;
mod objects;
mod options;
mod policy;
mod policy_store;
mod protect;
mod read;
mod signature;
mod signature_time_stamp;
#[cfg(test)]
mod tests;
mod unsigned;
mod uri;
mod validate;

pub use crate::xml::XmlError;
pub use age::{AgeOptions, AgePackaging};
pub use co_sign::Root;
pub use countersign::CountersignatureForm;
pub use facturae::{FacturaeOptions, FacturaeRole};
pub use objects::{
    Detached, Object, sign_detached, sign_enveloping, sign_enveloping_all, sign_manifest,
};
pub use options::Options;
pub use read::{
    Canonicalization, CertificateReference, CommitmentScope, Generation, IssuerSerial,
    LocatedElement, Property, Reference, Signature, SigningCertificate, Transform,
    UncoveredElement, XPathFilter,
};
pub use signature::PendingSignature;

use der::Encode;

pub(crate) use self::objects::sign_detached_in_root;
pub(crate) use self::signature::escape;
pub(crate) use co_sign::ids_of;
pub(crate) use read::signing_time;
pub(crate) use validate::Work;

use self::objects::check_mime_type;
use self::signature::{Draft, Signer, derive_id};
use crate::xml::DSIG;
use crate::{
    Certificate, DataToSign, Error, Pending, SignatureAlgorithm, SignatureValue, SigningTime, xml,
};

/// What an enveloped signature leaves out of the document it signs; there is no default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EnvelopedForm {
    /// `enveloped-signature`: only this signature, so it also protects every signature already in
    /// the content, and a later co-signature would break it.
    Alone,
    /// An XPath Filter 2.0 that leaves out every `ds:Signature`, open to later co-signatures.
    Open,
}

/// An XML document, read once.
#[derive(Debug, Clone)]
pub struct Document {
    xml: xml::Document,
    signatures: Vec<Signature>,
    located: Vec<read::Located>,
    uncovered: Vec<UncoveredElement>,
}

impl Document {
    /// Reads a whole XML 1.0 document in UTF-8, UTF-16, US-ASCII, ISO-8859-1, ISO-8859-2,
    /// ISO-8859-15 or windows-1252.
    ///
    /// A document that conforming readers could read differently is refused, never repaired.
    ///
    /// # Errors
    /// [`Error::Xml`] if the document is not namespace-well-formed, has a document type
    /// declaration, is in another version or encoding, has a relative namespace name or exceeds a
    /// fixed limit.
    pub fn open(bytes: &[u8]) -> Result<Self, Error> {
        let xml = xml::Document::parse(bytes)?;
        let (signatures, located) = read::signatures(&xml);
        Ok(Self {
            signatures,
            located,
            uncovered: read::uncovered(&xml),
            xml,
        })
    }

    /// Phase 1 of a B-B signature of the whole document, inserted as the last child of its root.
    ///
    /// `mime_type` becomes the `DataObjectFormat` of the document. Nothing else in the document
    /// changes, except that an empty-element root gets an end tag; what rades inserts is in the
    /// document's encoding, with characters it cannot hold as character references.
    ///
    /// # Errors
    /// - [`Error::AlreadySigned`] if the document holds a `ds:Signature`.
    /// - [`Error::InheritedXmlAttribute`] if the root carries `xml:base`, `xml:lang` or
    ///   `xml:space` and the options' signature canonicalization is not exclusive.
    /// - The errors of [`sign_enveloping`].
    pub fn sign_enveloped(
        &self,
        form: EnvelopedForm,
        mime_type: &str,
        certificate: &Certificate,
        algorithm: SignatureAlgorithm,
        signing_time: SigningTime,
        options: &Options,
    ) -> Result<PendingSignature, Error> {
        if self
            .xml
            .elements()
            .any(|e| self.xml.is(e, DSIG, "Signature"))
        {
            check_mime_type(mime_type)?;
            return Err(Error::AlreadySigned);
        }
        self.enveloped(
            form,
            mime_type,
            certificate,
            algorithm,
            signing_time,
            options,
        )
        .map(|(pending, _)| pending)
    }

    /// Phase 1 of a B-B co-signature of a document signed with the open enveloped form, inserted
    /// as the last child of its root with the co-signer's own form and options.
    ///
    /// Every reference of every earlier signature is evaluated before and after the insertion and
    /// has to cover the same octets, so earlier signatures keep validating; their bytes are kept.
    ///
    /// # Errors
    /// - [`Error::NoEnvelopedSignature`] if no signature references the whole document.
    /// - [`Error::ArchiveTimeStamp`] if a signature has an archive time stamp.
    /// - [`Error::EarlierSignatureBroken`] if the co-signature would change what an earlier
    ///   reference covers, as it does with a signature of the [`EnvelopedForm::Alone`] form.
    /// - [`Error::EarlierReferenceUnevaluable`] if rades cannot evaluate an earlier reference: an
    ///   unknown transform, or a target that is ambiguous or outside the document.
    /// - The errors of [`Document::sign_enveloped`] but [`Error::AlreadySigned`].
    pub fn co_sign_enveloped(
        &self,
        form: EnvelopedForm,
        mime_type: &str,
        certificate: &Certificate,
        algorithm: SignatureAlgorithm,
        signing_time: SigningTime,
        options: &Options,
    ) -> Result<PendingSignature, Error> {
        let whole = |r: &Reference| matches!(r.uri(), Some("" | "#xpointer(/)"));
        if !self
            .signatures
            .iter()
            .any(|s| s.references().iter().any(whole))
        {
            check_mime_type(mime_type)?;
            return Err(Error::NoEnvelopedSignature);
        }
        let (pending, id) = self.enveloped(
            form,
            mime_type,
            certificate,
            algorithm,
            signing_time,
            options,
        )?;
        let after = xml::Document::parse(&pending.unsigned())?;
        protect::check(&self.xml, &after, &[&id], &[])?;
        Ok(pending)
    }

    fn enveloped(
        &self,
        form: EnvelopedForm,
        mime_type: &str,
        certificate: &Certificate,
        algorithm: SignatureAlgorithm,
        signing_time: SigningTime,
        options: &Options,
    ) -> Result<(PendingSignature, String), Error> {
        check_mime_type(mime_type)?;
        let content = options.content_c14n()?;
        let leave_out = match form {
            EnvelopedForm::Alone => signature::Transform::Enveloped,
            EnvelopedForm::Open => signature::Transform::SubtractSignatures,
        };
        let id = derive_id(&[
            b"enveloped",
            match form {
                EnvelopedForm::Alone => b"alone",
                EnvelopedForm::Open => b"open",
            },
            self.xml.bytes(),
            mime_type.as_bytes(),
            &certificate.inner().to_der()?,
            algorithm.to_string().as_bytes(),
            signing_time.to_xml().as_bytes(),
            options.written_canonicalization()?.uri().as_bytes(),
            content.uri().as_bytes(),
        ]);
        Draft {
            objects: String::new(),
            references: vec![signature::Reference {
                uri: String::new(),
                kind: None,
                transforms: vec![leave_out, signature::Transform::Canonicalize(content)],
                digest: None,
                mime_type: Some(mime_type.to_owned()),
                output: None,
            }],
            signer: Signer {
                certificate: certificate.clone(),
                algorithm,
                time: signing_time,
                options: options.clone(),
            },
            content_time_stamp: None,
            individual_time_stamps: Vec::new(),
            id: id.clone(),
            splice: self.place(options, None)?,
        }
        .pending()
        .map(|pending| (pending, id))
    }

    /// The identifier values that more than one element has, in the order they first appear.
    ///
    /// An identifier is the value of an attribute whose local name is `id` in any case, such as
    /// `Id` or `xml:id`.
    #[must_use]
    pub fn repeated_ids(&self) -> Vec<&str> {
        self.xml.repeated_ids()
    }

    /// The signatures that countersign no other, in document order, each with its
    /// countersignatures: the roots of the signer tree.
    ///
    /// Reading runs no transform, fetches nothing and verifies nothing.
    #[must_use]
    pub fn signatures(&self) -> &[Signature] {
        &self.signatures
    }

    /// The largest elements that no reference of any signature points at, in document order.
    ///
    /// A reference covers its target before any transform: a reference to the whole document
    /// covers every element, even if a transform then leaves some out.
    #[must_use]
    pub fn uncovered_elements(&self) -> &[UncoveredElement] {
        &self.uncovered
    }
}

impl Pending for PendingSignature {
    type Output = Vec<u8>;

    fn data_to_sign(&self) -> &[DataToSign] {
        PendingSignature::data_to_sign(self)
    }

    fn complete(self, values: &[SignatureValue]) -> Result<Vec<u8>, Error> {
        PendingSignature::complete(self, values)
    }
}
