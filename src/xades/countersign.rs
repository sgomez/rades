//! Countersignatures (EN 319 132-1, section 5.2.7): of the `ds:SignatureValue` of signatures
//! already in a document, enveloped in their unsigned properties or detached beside them.

use der::Encode;

use super::signature::{self, Draft, PendingSignature, Signer, derive_id};
use super::{Document, Options, protect, uri};
use crate::cades::SignerPath;
use crate::xml::{self, DSIG};
use crate::{Certificate, Error, SignatureAlgorithm, SigningTime};

/// Where a countersignature goes; there is no default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CountersignatureForm {
    /// A `CounterSignature` in the target's `UnsignedSignatureProperties`, which are inserted
    /// when missing.
    Enveloped,
    /// A `ds:Signature` last in the root of the document, or in the element
    /// [`Options::insertion_point`] names.
    Detached,
}

impl Document {
    /// Phase 1 of B-B countersignatures: one data to sign for each of `targets`, in that order,
    /// over the whole canonicalized `ds:SignatureValue` element of the signature it names.
    ///
    /// Targets are paths in the signer tree of [`Document::signatures`], and may be
    /// countersignatures. Each countersignature references the target's `ds:SignatureValue` by
    /// its `Id`, with the countersigned signature type, and canonicalizes it with the options'
    /// content canonicalization. `certificate`, `algorithm`, `signing_time` and `options` are the
    /// same for all.
    ///
    /// Every reference of every earlier signature is evaluated before and after the insertion
    /// and has to cover the same octets; the bytes of the document are kept.
    ///
    /// # Errors
    /// - [`Error::NoCountersignatureTarget`] if `targets` is empty, and
    ///   [`Error::RepeatedCountersignatureTarget`] if it names a signature twice.
    /// - [`Error::SignerNotFound`] if the tree has no signature at a path.
    /// - [`Error::SignatureValueWithoutId`] if a target's `ds:SignatureValue` has no `Id`, which
    ///   rades never adds: with no `XPath`, nothing else names it.
    /// - [`Error::RepeatedId`] if another element has that `Id` too.
    /// - [`Error::InheritedXmlAttribute`] if a target or an ancestor carries `xml:base`,
    ///   `xml:lang` or `xml:space` and the content canonicalization is not exclusive.
    /// - [`Error::NoQualifyingProperties`] if an enveloped countersignature's target has no
    ///   XAdES 1.3.2 ones, and [`Error::InsertionPointNotSupported`] if its options name a place.
    /// - [`Error::EmptyElement`] if the element that would hold it is an empty-element tag.
    /// - [`Error::RootIsSignature`] for a detached countersignature in a document whose root is a
    ///   signature, and those of [`Document::sign_internally_detached`] about its insertion point.
    /// - The errors of [`Document::co_sign_enveloped`] about earlier signatures.
    /// - The errors of [`sign_enveloping`](super::sign_enveloping) about the certificate, the
    ///   algorithm and the options.
    pub fn countersign(
        &self,
        targets: &[SignerPath],
        form: CountersignatureForm,
        certificate: &Certificate,
        algorithm: SignatureAlgorithm,
        signing_time: SigningTime,
        options: &Options,
    ) -> Result<PendingSignature, Error> {
        if targets.is_empty() {
            return Err(Error::NoCountersignatureTarget);
        }
        if form == CountersignatureForm::Enveloped {
            options.no_insertion_point()?;
        }
        let content = options.content_c14n()?;
        let identifiers = self.xml.identifiers();
        let der = certificate.inner().to_der()?;
        let mut pending = Vec::with_capacity(targets.len());
        let mut ids = Vec::with_capacity(targets.len());
        for (position, target) in targets.iter().enumerate() {
            if targets[..position].contains(target) {
                return Err(Error::RepeatedCountersignatureTarget);
            }
            let node = target
                .find_in(&self.located, |l| l.countersignatures())?
                .node;
            let value_id = self
                .xml
                .child(node, DSIG, "SignatureValue")
                .and_then(|value| self.xml.attribute(value, "Id"))
                .ok_or(Error::SignatureValueWithoutId)?;
            if matches!(identifiers.get(value_id), Some(None)) {
                return Err(Error::RepeatedId {
                    id: value_id.to_owned(),
                });
            }
            if content.method != xml::Method::Exclusive {
                if let Some(attribute) = self.xml.inheritable_attribute(node) {
                    return Err(Error::InheritedXmlAttribute { attribute });
                }
            }
            if form == CountersignatureForm::Detached
                && self.xml.is(self.xml.root(), DSIG, "Signature")
            {
                return Err(Error::RootIsSignature);
            }
            let id = derive_id(&[
                b"countersignature",
                match form {
                    CountersignatureForm::Enveloped => b"enveloped",
                    CountersignatureForm::Detached => b"detached",
                },
                self.xml.bytes(),
                value_id.as_bytes(),
                &der,
                algorithm.to_string().as_bytes(),
                signing_time.to_xml().as_bytes(),
                options.written_canonicalization()?.uri().as_bytes(),
                content.uri().as_bytes(),
            ]);
            let splice = match form {
                CountersignatureForm::Enveloped => {
                    let place = self.unsigned_signature_property(node)?;
                    let open = format!("<xades:CounterSignature{} Id=\"cs-{id}\">", place.declare);
                    place.wrapped(&open, "</xades:CounterSignature>")
                }
                CountersignatureForm::Detached => self.place(options, None)?,
            };
            pending.push(
                Draft {
                    objects: String::new(),
                    references: vec![signature::Reference {
                        uri: format!("#{value_id}"),
                        kind: Some(uri::COUNTERSIGNED),
                        transforms: vec![signature::Transform::Canonicalize(content.clone())],
                        digest: None,
                        mime_type: options.is_age().then(|| String::from("text/xml")),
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
                    splice,
                }
                .pending()?,
            );
            ids.push(id);
        }
        let pending = PendingSignature::all(pending);
        let after = xml::Document::parse(&pending.unsigned())?;
        let added: Vec<&str> = ids.iter().map(String::as_str).collect();
        protect::check(&self.xml, &after, &added, &self.external_uris())?;
        Ok(pending)
    }

    /// The URIs of `ds:SignedInfo` references outside the document, which cannot be this document:
    /// it holds their signature values.
    fn external_uris(&self) -> Vec<&str> {
        self.xml
            .elements()
            .filter(|&e| self.xml.is(e, DSIG, "Reference"))
            .filter(|&e| {
                self.xml
                    .parent(e)
                    .is_some_and(|info| self.xml.is(info, DSIG, "SignedInfo"))
            })
            .filter_map(|e| self.xml.attribute(e, "URI"))
            .filter(|uri| !uri.is_empty() && !uri.starts_with('#'))
            .collect()
    }
}
