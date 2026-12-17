//! Countersignatures (EN 319 132-1, section 5.2.7): of the `ds:SignatureValue` of signatures
//! already in a document, enveloped in their unsigned properties or detached beside them.

use std::fmt::Write as _;

use der::Encode;

use super::signature::{self, Draft, PendingSignature, Signer, derive_id};
use super::{Document, Options, protect, read, uri};
use crate::xml::{self, DSIG, NodeId, Splice};
use crate::{Certificate, Error, SignatureAlgorithm, SigningTime};

/// Where a countersignature goes; there is no default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CountersignatureForm {
    /// A `CounterSignature` in the target's `UnsignedSignatureProperties`, which are inserted
    /// when missing.
    Enveloped,
    /// A `ds:Signature` last in the root of the document, beside the target.
    Detached,
}

/// Where a signature is in the signer tree of a [`Document`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SignaturePath {
    signature: usize,
    countersignatures: Vec<usize>,
}

impl SignaturePath {
    /// The signature at this position of [`Document::signatures`].
    #[must_use]
    pub fn signature(position: usize) -> Self {
        Self {
            signature: position,
            countersignatures: Vec::new(),
        }
    }

    /// The one at this position of its
    /// [`Signature::countersignatures`](super::Signature::countersignatures).
    #[must_use]
    pub fn countersignature(mut self, position: usize) -> Self {
        self.countersignatures.push(position);
        self
    }

    /// The position of the signature in the order of `parents`.
    fn find(&self, parents: &[Option<usize>]) -> Result<usize, Error> {
        let at = |parent: Option<usize>, position: usize| {
            let level = read::children_of(parents, parent);
            level.get(position).copied().ok_or(Error::SignerNotFound {
                signer: position,
                signers: level.len(),
            })
        };
        self.countersignatures
            .iter()
            .try_fold(at(None, self.signature)?, |index, &position| {
                at(Some(index), position)
            })
    }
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
    /// - [`Error::NoQualifyingProperties`] if an enveloped countersignature's target has none.
    /// - [`Error::EmptyElement`] if the element that would hold it is an empty-element tag.
    /// - [`Error::RootIsSignature`] for a detached countersignature in a document whose root is a
    ///   signature.
    /// - The errors of [`Document::co_sign_enveloped`] about earlier signatures.
    /// - The errors of [`sign_enveloping`](super::sign_enveloping) about the certificate, the
    ///   algorithm and the options.
    pub fn countersign(
        &self,
        targets: &[SignaturePath],
        form: CountersignatureForm,
        certificate: &Certificate,
        algorithm: SignatureAlgorithm,
        signing_time: SigningTime,
        options: &Options,
    ) -> Result<PendingSignature, Error> {
        if targets.is_empty() {
            return Err(Error::NoCountersignatureTarget);
        }
        let (nodes, parents) = read::signer_tree(&self.xml);
        let content = options.content_c14n()?;
        let identifiers = self.xml.identifiers();
        let der = certificate.inner().to_der()?;
        let mut pending = Vec::with_capacity(targets.len());
        let mut ids = Vec::with_capacity(targets.len());
        for (position, target) in targets.iter().enumerate() {
            if targets[..position].contains(target) {
                return Err(Error::RepeatedCountersignatureTarget);
            }
            let node = nodes[target.find(&parents)?];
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
                CountersignatureForm::Enveloped => self.unsigned_signature_properties(node, &id)?,
                CountersignatureForm::Detached => self.xml.last_child_of_root(),
            };
            pending.push(
                Draft {
                    objects: String::new(),
                    member_formats: Vec::new(),
                    references: vec![signature::Reference {
                        uri: format!("#{value_id}"),
                        kind: Some(uri::COUNTERSIGNED),
                        transforms: vec![signature::Transform::Canonicalize(content.clone())],
                        digest: None,
                        mime_type: None,
                        output: None,
                    }],
                    signer: Signer {
                        certificate: certificate.clone(),
                        algorithm,
                        time: signing_time,
                        options: options.clone(),
                    },
                    content_time_stamp: None,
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

    /// The URIs of `ds:SignedInfo` references outside the document, which no insertion changes.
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

    /// The place of the `CounterSignature` of the countersignature `id` in the unsigned signature
    /// properties of `signature`, wrapped in whatever of them is missing.
    fn unsigned_signature_properties(&self, signature: NodeId, id: &str) -> Result<Splice, Error> {
        let xml = &self.xml;
        let properties =
            read::qualifying_properties(xml, signature).ok_or(Error::NoQualifyingProperties)?;
        let namespace = xml
            .element(properties)
            .and_then(|e| e.namespace.clone())
            .expect("qualifying properties are in a XAdES namespace");
        let unsigned = xml.child(properties, &namespace, "UnsignedProperties");
        let signature_properties =
            unsigned.and_then(|u| xml.child(u, &namespace, "UnsignedSignatureProperties"));
        let (holder, splice, missing): (_, _, &[&str]) = match (unsigned, signature_properties) {
            (_, Some(holder)) => (holder, xml.before_end_tag(holder), &[]),
            (Some(holder), None) => (
                holder,
                xml.after_start_tag(holder),
                &["UnsignedSignatureProperties"],
            ),
            (None, None) => (
                properties,
                xml.before_end_tag(properties),
                &["UnsignedProperties", "UnsignedSignatureProperties"],
            ),
        };
        let splice = splice.ok_or_else(|| Error::EmptyElement {
            name: xml
                .element(holder)
                .map(xml::Element::qname)
                .unwrap_or_default(),
        })?;
        let declaration = if splice.binds("xades", &namespace) {
            String::new()
        } else {
            format!(" xmlns:xades=\"{}\"", signature::escape(&namespace, true))
        };
        let mut open = String::new();
        let mut close = String::new();
        for (i, name) in missing.iter().enumerate() {
            let declared = if i == 0 { declaration.as_str() } else { "" };
            let _ = write!(open, "<xades:{name}{declared}>");
            close.insert_str(0, &format!("</xades:{name}>"));
        }
        let declared = if missing.is_empty() {
            declaration.as_str()
        } else {
            ""
        };
        let _ = write!(open, "<xades:CounterSignature{declared} Id=\"cs-{id}\">");
        close.insert_str(0, "</xades:CounterSignature>");
        Ok(splice.wrapped(open, close, Some(("xades", &namespace))))
    }
}
