//! Internally detached signatures, and where a signature goes in an open XML.

use der::Encode;

use super::objects::check_mime_type;
use super::signature::{self, Draft, Signer, derive_id};
use super::{Document, Options, PendingSignature, protect};
use crate::xml::{self, DSIG, NodeId, Splice};
use crate::{Certificate, Error, SignatureAlgorithm, SigningTime};

impl Document {
    /// Phase 1 of a B-B signature of the element whose `xml:id` or `id` attribute has the value
    /// `target`, inserted as the last child of the root or of the element
    /// [`Options::insertion_point`] names.
    ///
    /// AutoFirma 1.8.2, and so @firma, resolves a target named by `Id` and not one named by `xml:id`;
    /// rades accepts both, since the target is the caller's.
    ///
    /// `mime_type` becomes the `DataObjectFormat` of the element, which is canonicalized with the
    /// options' content canonicalization.
    ///
    /// # Errors
    /// - [`Error::AlreadySigned`] if the document holds a `ds:Signature`.
    /// - [`Error::IdentifierMissing`] or [`Error::IdentifierRepeated`] if `target`, or the
    ///   insertion point, names no element or more than one.
    /// - [`Error::SignatureInsideSigned`] if the signature would stand inside `target`.
    /// - [`Error::TargetInsideSignature`] if `target` or the insertion point is part of a
    ///   signature.
    /// - [`Error::EmptyInsertionPoint`] if the insertion point is empty and is not the root.
    /// - [`Error::InheritedXmlAttribute`] if an ancestor of `target` carries `xml:base`,
    ///   `xml:lang` or `xml:space` and the content canonicalization is not exclusive.
    /// - The errors of [`sign_enveloping`](super::sign_enveloping).
    pub fn sign_internally_detached(
        &self,
        target: &str,
        mime_type: &str,
        certificate: &Certificate,
        algorithm: SignatureAlgorithm,
        signing_time: SigningTime,
        options: &Options,
    ) -> Result<PendingSignature, Error> {
        check_mime_type(mime_type)?;
        if self
            .xml
            .elements()
            .any(|e| self.xml.is(e, DSIG, "Signature"))
        {
            return Err(Error::AlreadySigned);
        }
        let signer = Signer {
            certificate: certificate.clone(),
            algorithm,
            time: signing_time,
            options: options.clone(),
        };
        self.internally_detached(b"internally-detached", target, mime_type, false, signer)
            .map(|(pending, _)| pending)
    }

    /// Phase 1 of a B-B co-signature of an internally detached signature, over the same element.
    ///
    /// The co-signature goes as by [`Document::sign_internally_detached`], with the co-signer's own
    /// algorithm, time and options. A signature whose reference only decodes base64, as
    /// AutoFirma's, is co-signed the same way. Earlier signatures are protected as by
    /// [`Document::co_sign_enveloped`].
    ///
    /// # Errors
    /// - [`Error::NoInternallyDetachedSignature`] if no signature has a reference to `target`.
    /// - The errors of [`Document::sign_internally_detached`] but [`Error::AlreadySigned`], and
    ///   those of [`Document::co_sign_enveloped`] about earlier signatures.
    pub fn co_sign_internally_detached(
        &self,
        target: &str,
        mime_type: &str,
        certificate: &Certificate,
        algorithm: SignatureAlgorithm,
        signing_time: SigningTime,
        options: &Options,
    ) -> Result<PendingSignature, Error> {
        check_mime_type(mime_type)?;
        let node = self.element_named(target)?;
        self.reject_part_of_signature(node)?;
        let earlier = self.references_to(target);
        if earlier.is_empty() {
            return Err(Error::NoInternallyDetachedSignature);
        }
        let base64 = earlier.iter().all(|&r| self.only_transform_is_base64(r));
        if base64 {
            for (i, &reference) in earlier.iter().enumerate() {
                self.xml.reference_output(reference).map_err(|e| {
                    Error::EarlierReferenceUnevaluable {
                        signature: 0,
                        reference: i + 1,
                        reason: e.to_string(),
                    }
                })?;
            }
        }
        let signer = Signer {
            certificate: certificate.clone(),
            algorithm,
            time: signing_time,
            options: options.clone(),
        };
        let (pending, id) = self.internally_detached(
            b"co-sign-internally-detached",
            target,
            mime_type,
            base64,
            signer,
        )?;
        let after = xml::Document::parse(&pending.unsigned())?;
        protect::check(&self.xml, &after, &[&id], &[])?;
        Ok(pending)
    }

    fn internally_detached(
        &self,
        kind: &[u8],
        target: &str,
        mime_type: &str,
        base64: bool,
        signer: Signer,
    ) -> Result<(PendingSignature, String), Error> {
        let node = self.element_named(target)?;
        self.reject_part_of_signature(node)?;
        let content = signer.options.content_c14n()?;
        if !base64 && content.method != xml::Method::Exclusive {
            if let Some(attribute) = self.xml.inherited_attribute(node) {
                return Err(Error::InheritedXmlAttribute { attribute });
            }
        }
        let splice = self.place(&signer.options, Some(node))?;
        let der = signer.certificate.inner().to_der()?;
        let algorithm = signer.algorithm.to_string();
        let time = signer.time.to_xml();
        let policy = signer.options.policy_property()?;
        let id = derive_id(&[
            kind,
            self.xml.bytes(),
            target.as_bytes(),
            signer.options.insertion_id().unwrap_or_default().as_bytes(),
            mime_type.as_bytes(),
            &der,
            algorithm.as_bytes(),
            time.as_bytes(),
            signer.options.written_canonicalization()?.uri().as_bytes(),
            content.uri().as_bytes(),
            &[u8::from(base64)],
            policy.as_bytes(),
        ]);
        Draft {
            objects: String::new(),
            references: vec![signature::Reference {
                uri: format!("#{target}"),
                kind: None,
                transforms: vec![if base64 {
                    signature::Transform::Base64
                } else {
                    signature::Transform::Canonicalize(content)
                }],
                digest: None,
                mime_type: Some(mime_type.to_owned()),
                output: None,
            }],
            signer,
            content_time_stamp: None,
            individual_time_stamps: Vec::new(),
            id: id.clone(),
            splice,
        }
        .pending()
        .map(|pending| (pending, id))
    }

    /// Where a signature goes: the last child of the root, or of the element the options name,
    /// which is not `signed` nor inside it.
    pub(super) fn place(&self, options: &Options, signed: Option<NodeId>) -> Result<Splice, Error> {
        let host = match options.insertion_id() {
            None => self.xml.root(),
            Some(id) => self.element_named(id)?,
        };
        self.reject_part_of_signature(host)?;
        if signed.is_some_and(|s| {
            std::iter::once(host)
                .chain(self.xml.ancestors(host))
                .any(|n| n == s)
        }) {
            return Err(Error::SignatureInsideSigned);
        }
        if host == self.xml.root() {
            return Ok(self.xml.last_child_of_root());
        }
        self.xml.last_child_of(host).ok_or_else(|| {
            Error::EmptyInsertionPoint(options.insertion_id().unwrap_or_default().to_owned())
        })
    }

    /// The one element with the identifier `id`.
    fn element_named(&self, id: &str) -> Result<NodeId, Error> {
        match self.xml.identifiers().get(id) {
            None => Err(Error::IdentifierMissing(id.to_owned())),
            Some(None) => Err(Error::IdentifierRepeated(id.to_owned())),
            Some(Some(node)) => Ok(*node),
        }
    }

    fn reject_part_of_signature(&self, node: NodeId) -> Result<(), Error> {
        if std::iter::once(node)
            .chain(self.xml.ancestors(node))
            .any(|n| self.xml.is(n, DSIG, "Signature"))
        {
            return Err(Error::TargetInsideSignature);
        }
        Ok(())
    }

    /// The `ds:Reference` elements of every signature whose URI is `#target`.
    fn references_to(&self, target: &str) -> Vec<NodeId> {
        let uri = format!("#{target}");
        self.xml
            .elements()
            .filter(|&e| self.xml.is(e, DSIG, "Signature"))
            .filter_map(|s| self.xml.child(s, DSIG, "SignedInfo"))
            .flat_map(|info| self.xml.children_named(info, DSIG, "Reference"))
            .filter(|&r| self.xml.attribute(r, "URI") == Some(uri.as_str()))
            .collect()
    }
}
