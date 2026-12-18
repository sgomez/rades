//! Co-signatures of enveloping and detached signatures, which hold both signatures in one root.

use der::Encode;

use super::objects::{Detached, external_references};
use super::signature::{self, Draft, Signer, derive_id, escape};
use super::{Document, Options, PendingSignature, protect, uri};
use crate::xml::{self, DSIG, NodeId};
use crate::{Certificate, Error, SignatureAlgorithm, SigningTime};

/// What a co-signature writes when the signature it co-signs names no MIME type.
const UNKNOWN_MIME_TYPE: &str = "application/octet-stream";

/// The element that holds a co-signed signature and its co-signatures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Root<'a> {
    name: &'a str,
    namespace: Option<&'a str>,
}

impl<'a> Root<'a> {
    /// An element in no namespace, such as AutoFirma's `AFIRMA`.
    #[must_use]
    pub fn new(name: &'a str) -> Self {
        Self {
            name,
            namespace: None,
        }
    }

    /// An element in `namespace`, whose name needs a prefix: a default namespace is refused.
    #[must_use]
    pub fn in_namespace(name: &'a str, namespace: &'a str) -> Self {
        Self {
            name,
            namespace: Some(namespace),
        }
    }

    pub(super) fn tags(&self) -> Result<(String, String), Error> {
        let start = match self.namespace {
            None => format!("<{}>", self.name),
            Some(namespace) => {
                let Some((prefix, _)) = self.name.split_once(':') else {
                    return Err(Error::DefaultNamespaceRoot);
                };
                format!(
                    "<{} xmlns:{prefix}=\"{}\">",
                    self.name,
                    escape(namespace, true)
                )
            }
        };
        Ok((start, format!("</{}>", self.name)))
    }

    /// The prefix the start tag binds and its namespace.
    pub(super) fn binding(&self) -> Option<(&'a str, &'a str)> {
        let namespace = self.namespace?;
        Some((self.name.split_once(':')?.0, namespace))
    }

    /// Whether `document`'s root has this name and namespace.
    fn names_root_of(&self, document: &xml::Document) -> bool {
        document
            .element(document.root())
            .is_some_and(|e| e.qname() == self.name && e.namespace.as_deref() == self.namespace)
    }

    fn invalid(&self) -> Error {
        Error::InvalidRoot {
            name: self.name.to_owned(),
        }
    }
}

impl Document {
    /// Phase 1 of a B-B co-signature of an enveloping signature, which references each of its
    /// `ds:Object` elements as `#<id>`, with no `Type`.
    ///
    /// A document whose root is the signature is wrapped in a new root `root`, after anything
    /// before it, such as the XML declaration; the co-signature goes last in the root. Each
    /// reference has the MIME type of the co-signed one, or `application/octet-stream` if it names
    /// none. Earlier signatures are protected as by [`Document::co_sign_enveloped`].
    ///
    /// # Errors
    /// - [`Error::NoEnvelopingSignature`] if neither the root nor its first `ds:Signature` child is
    ///   a signature whose references, but for its signed properties and `KeyInfo`, all point at
    ///   its own `ds:Object` elements.
    /// - [`Error::DefaultNamespaceRoot`], [`Error::InvalidRoot`] or [`Error::RootMismatch`] if
    ///   `root` declares a default namespace, is not one element name, or is not the root that
    ///   already holds the signatures.
    /// - [`Error::EarlierSignedInfoBroken`] or [`Error::EarlierSignedInfoUnevaluable`] if the new
    ///   root would change the canonical `ds:SignedInfo` of an earlier signature, or rades cannot
    ///   tell.
    /// - The errors of [`Document::co_sign_enveloped`] but [`Error::NoEnvelopedSignature`].
    pub fn co_sign_enveloping(
        &self,
        root: Root,
        certificate: &Certificate,
        algorithm: SignatureAlgorithm,
        signing_time: SigningTime,
        options: &Options,
    ) -> Result<PendingSignature, Error> {
        let content = options.content_c14n()?;
        let signature = self.co_signed().ok_or(Error::NoEnvelopingSignature)?;
        let mut references = Vec::new();
        for (i, reference) in self.content_references(signature).into_iter().enumerate() {
            let target = self
                .xml
                .attribute(reference, "URI")
                .and_then(|uri| uri.strip_prefix('#'))
                .and_then(|id| self.xml.identifiers().get(id).copied().flatten());
            if !target.is_some_and(|t| {
                self.xml.parent(t) == Some(signature) && self.xml.is(t, DSIG, "Object")
            }) {
                return Err(Error::NoEnvelopingSignature);
            }
            let base64 = self.only_transform_is_base64(reference);
            if base64 {
                self.xml.reference_output(reference).map_err(|e| {
                    Error::EarlierReferenceUnevaluable {
                        signature: self.position(signature),
                        reference: i + 1,
                        reason: e.to_string(),
                    }
                })?;
            }
            references.push(signature::Reference {
                uri: self
                    .xml
                    .attribute(reference, "URI")
                    .unwrap_or_default()
                    .to_owned(),
                kind: None,
                transforms: vec![if base64 {
                    signature::Transform::Base64
                } else {
                    signature::Transform::Canonicalize(content.clone())
                }],
                digest: None,
                mime_type: Some(self.mime_type(signature, reference)),
                output: None,
            });
        }
        if references.is_empty() {
            return Err(Error::NoEnvelopingSignature);
        }
        let signer = Signer {
            certificate: certificate.clone(),
            algorithm,
            time: signing_time,
            options: options.clone(),
        };
        self.co_sign_in_root(root, references, &[], b"co-sign-enveloping", signer)
    }

    /// Phase 1 of a B-B co-signature of a detached signature, over the same objects.
    ///
    /// `references` name the objects by the URIs the co-signed signature uses, and the
    /// co-signature goes as by [`Document::co_sign_enveloping`].
    ///
    /// # Errors
    /// - [`Error::NoDetachedSignature`] if neither the root nor its first `ds:Signature` child is
    ///   a signature whose references, but for its signed properties and `KeyInfo`, all point
    ///   outside the document.
    /// - [`Error::DetachedContentMismatch`] if the URIs of `references` are not those.
    /// - The errors of [`sign_detached`](super::sign_detached) and of
    ///   [`Document::co_sign_enveloping`] but [`Error::NoEnvelopingSignature`].
    pub fn co_sign_detached(
        &self,
        root: Root,
        references: &[Detached],
        certificate: &Certificate,
        algorithm: SignatureAlgorithm,
        signing_time: SigningTime,
        options: &Options,
    ) -> Result<PendingSignature, Error> {
        let detached = external_references(references, algorithm)?;
        let signature = self.co_signed().ok_or(Error::NoDetachedSignature)?;
        let mut theirs = Vec::new();
        for reference in self.content_references(signature) {
            match self.xml.attribute(reference, "URI") {
                Some(uri) if !uri.is_empty() && !uri.starts_with('#') => theirs.push(uri),
                _ => return Err(Error::NoDetachedSignature),
            }
        }
        if theirs.is_empty() {
            return Err(Error::NoDetachedSignature);
        }
        let mut ours: Vec<&str> = detached.iter().map(|r| r.uri.as_str()).collect();
        ours.sort_unstable();
        ours.dedup();
        theirs.sort_unstable();
        theirs.dedup();
        if ours != theirs {
            return Err(Error::DetachedContentMismatch);
        }
        let signer = Signer {
            certificate: certificate.clone(),
            algorithm,
            time: signing_time,
            options: options.clone(),
        };
        self.co_sign_in_root(root, detached, &theirs, b"co-sign-detached", signer)
    }

    /// Phase 1 of a B-B detached signature over `references`, added last to `root`, which holds
    /// the earlier signatures; unlike [`Document::co_sign_detached`], the references need not be
    /// theirs.
    pub(crate) fn co_sign_detached_in_root(
        &self,
        root: Root,
        references: &[Detached],
        certificate: &Certificate,
        algorithm: SignatureAlgorithm,
        signing_time: SigningTime,
        options: &Options,
    ) -> Result<PendingSignature, Error> {
        let detached = external_references(references, algorithm)?;
        let external: Vec<&str> = self
            .xml
            .elements()
            .filter(|&e| self.xml.is(e, DSIG, "Reference"))
            .filter_map(|e| self.xml.attribute(e, "URI"))
            .filter(|uri| !uri.is_empty() && !uri.starts_with('#'))
            .collect();
        let signer = Signer {
            certificate: certificate.clone(),
            algorithm,
            time: signing_time,
            options: options.clone(),
        };
        self.co_sign_in_root(
            root,
            detached,
            &external,
            b"co-sign-detached-in-root",
            signer,
        )
    }

    /// The MIME type an earlier signature's `DataObjectFormat` gives the first of its references
    /// whose URI `covers` accepts.
    pub(crate) fn detached_mime_type(&self, covers: impl Fn(&str) -> bool) -> Option<String> {
        self.xml
            .elements()
            .filter(|&e| self.xml.is(e, DSIG, "Signature"))
            .find_map(|signature| {
                self.content_references(signature)
                    .into_iter()
                    .filter(|&r| self.xml.attribute(r, "URI").is_some_and(&covers))
                    .find_map(|r| self.format_mime_type(signature, r))
            })
    }

    fn co_sign_in_root(
        &self,
        root: Root,
        references: Vec<signature::Reference>,
        untouched: &[&str],
        kind: &[u8],
        signer: Signer,
    ) -> Result<PendingSignature, Error> {
        signer.options.no_insertion_point()?;
        let (start, end) = root.tags()?;
        let host = if self.xml.is(self.xml.root(), DSIG, "Signature") {
            let wrapped = xml::Document::parse(&self.xml.wrap_root(&start, &end))
                .map_err(|_| root.invalid())?;
            let element = wrapped
                .element(wrapped.root())
                .expect("the root is an element");
            if !root.names_root_of(&wrapped)
                || !element.attributes.is_empty()
                || element.declarations.len() != usize::from(root.namespace.is_some())
            {
                return Err(root.invalid());
            }
            wrapped
        } else if root.names_root_of(&self.xml) {
            self.xml.clone()
        } else {
            let found = self.xml.element(self.xml.root());
            return Err(Error::RootMismatch {
                found: found.map(xml::Element::qname).unwrap_or_default(),
            });
        };
        let der = signer.certificate.inner().to_der()?;
        let algorithm = signer.algorithm.to_string();
        let time = signer.time.to_xml();
        let written = signer.options.written_canonicalization()?;
        let content = signer.options.content_c14n()?;
        let policy = signer.options.policy_property()?;
        let mut parts: Vec<&[u8]> = vec![
            kind,
            self.xml.bytes(),
            start.as_bytes(),
            &der,
            algorithm.as_bytes(),
            time.as_bytes(),
            written.uri().as_bytes(),
            content.uri().as_bytes(),
            policy.as_bytes(),
        ];
        for reference in &references {
            parts.extend([
                reference.uri.as_bytes(),
                reference
                    .mime_type
                    .as_deref()
                    .unwrap_or_default()
                    .as_bytes(),
                reference.digest.as_deref().unwrap_or_default(),
            ]);
        }
        let id = derive_id(&parts);
        let pending = Draft {
            objects: String::new(),
            references,
            signer,
            content_time_stamp: None,
            individual_time_stamps: Vec::new(),
            id: id.clone(),
            splice: host.last_child_of_root(),
        }
        .pending()?;
        let after = xml::Document::parse(&pending.unsigned())?;
        protect::check(&self.xml, &after, &[&id], untouched)?;
        Ok(pending)
    }

    /// The root if it is a signature, or else the root's first `ds:Signature` child.
    fn co_signed(&self) -> Option<NodeId> {
        let root = self.xml.root();
        if self.xml.is(root, DSIG, "Signature") {
            Some(root)
        } else {
            self.xml.child(root, DSIG, "Signature")
        }
    }

    /// The position of `signature` among the document's signatures, from 1.
    fn position(&self, signature: NodeId) -> usize {
        self.xml
            .elements()
            .filter(|&e| self.xml.is(e, DSIG, "Signature"))
            .position(|e| e == signature)
            .map_or(0, |p| p + 1)
    }

    /// The references of `signature` but those to its signed properties and its `KeyInfo`.
    fn content_references(&self, signature: NodeId) -> Vec<NodeId> {
        let key_info = self
            .xml
            .child(signature, DSIG, "KeyInfo")
            .and_then(|k| self.xml.attribute(k, "Id"))
            .map(|id| format!("#{id}"));
        self.xml
            .child(signature, DSIG, "SignedInfo")
            .into_iter()
            .flat_map(|info| self.xml.children_named(info, DSIG, "Reference"))
            .filter(|&r| self.xml.attribute(r, "Type") != Some(uri::SIGNED_PROPERTIES))
            .filter(|&r| self.xml.attribute(r, "URI") != key_info.as_deref())
            .collect()
    }

    pub(super) fn only_transform_is_base64(&self, reference: NodeId) -> bool {
        let mut transforms = self
            .xml
            .child(reference, DSIG, "Transforms")
            .into_iter()
            .flat_map(|list| self.xml.children_named(list, DSIG, "Transform"));
        match (transforms.next(), transforms.next()) {
            (Some(only), None) => self.xml.attribute(only, "Algorithm") == Some(uri::BASE64),
            _ => false,
        }
    }

    /// The MIME type of the `DataObjectFormat` of `signature` for `reference`.
    fn mime_type(&self, signature: NodeId, reference: NodeId) -> String {
        self.format_mime_type(signature, reference)
            .unwrap_or_else(|| UNKNOWN_MIME_TYPE.to_owned())
    }

    fn format_mime_type(&self, signature: NodeId, reference: NodeId) -> Option<String> {
        let id = self.xml.attribute(reference, "Id")?;
        let target = format!("#{id}");
        self.xml
            .elements()
            .filter(|&e| self.xml.ancestors(e).any(|a| a == signature))
            .filter(|&e| {
                self.xml
                    .element(e)
                    .is_some_and(|e| e.local == "DataObjectFormat")
            })
            .filter(|&e| self.xml.attribute(e, "ObjectReference") == Some(target.as_str()))
            .flat_map(|e| self.xml.child_elements(e))
            .find(|&c| self.xml.element(c).is_some_and(|c| c.local == "MimeType"))
            .map(|m| self.xml.text_content(m).trim().to_owned())
            .filter(|m| !m.is_empty())
    }
}

impl PendingSignature {
    /// Every `Id` attribute of the document, in document order.
    pub(crate) fn element_ids(&self) -> Vec<String> {
        ids_of(&self.unsigned())
    }
}

/// Every `Id` attribute of the XML `bytes`, in document order; none if it does not parse.
pub(crate) fn ids_of(bytes: &[u8]) -> Vec<String> {
    let Ok(document) = xml::Document::parse(bytes) else {
        return Vec::new();
    };
    document
        .elements()
        .filter_map(|e| document.attribute(e, "Id").map(str::to_owned))
        .collect()
}
