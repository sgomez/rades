//! An XML opened once, with the operations on it (ADR-0004).

use rand_core::CryptoRng;

use super::draft::{
    self, Draft, Host, Reference, Source, Transform, child, countersigned_reference, derive_id,
    detached_reference, seed,
};
use super::existing::{check_insertion, signature, unsigned_place};
use super::write::{self, COUNTERSIGNED, SIGNED_PROPERTIES, XADES, hex};
use super::{DetachedDocument, Enveloped, Options, PendingSignature, Signer, XadesError};
use crate::time_stamp::{TimeStampRequest, TimeStampToken};
use crate::xml::{self, DSIG, Position};
use crate::{DigestAlgorithm, Error, ObjectIdentifier};

/// An XML document to sign, co-sign, countersign or augment.
#[derive(Debug, Clone)]
pub struct Document {
    doc: xml::Document,
}

/// A `ds:Signature` in a document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureInfo {
    /// Its `Id`, if it has one.
    pub id: Option<String>,
    /// Whether it sits in another signature's `CounterSignature`.
    pub countersignature: bool,
}

impl Document {
    /// Reads a whole XML document.
    pub fn open(bytes: &[u8]) -> Result<Self, Error> {
        Ok(Self {
            doc: xml::Document::parse(bytes)?,
        })
    }

    /// Every `ds:Signature`, in document order.
    #[must_use]
    pub fn signatures(&self) -> Vec<SignatureInfo> {
        let doc = &self.doc;
        doc.descendants(xml::Document::document_node())
            .filter(|&n| doc.is_signature(n))
            .map(|n| SignatureInfo {
                id: doc
                    .element(n)
                    .and_then(|e| e.attribute(None, "Id"))
                    .map(str::to_owned),
                countersignature: doc.ancestors(n).any(|a| doc.is_signature(a)),
            })
            .collect()
    }

    /// Phase 1 of an enveloped or internally detached signature, the last child of the root or
    /// of [`Options::parent`]; refused if it would break a signature already there.
    pub fn sign(
        &self,
        what: Enveloped<'_>,
        signer: Signer<'_>,
        options: &Options,
    ) -> Result<PendingSignature, Error> {
        let doc = &self.doc;
        let parent = match &options.parent {
            Some(id) => doc.find_id(id)?,
            None => doc.root(),
        };
        let element = doc.element(parent).expect("an identifier names an element");
        if element.end_tag.is_none() && parent != doc.root() {
            return Err(XadesError::EmptyElement(element.qname()).into());
        }
        check_insertion(doc, parent, true)?;
        let c14n = Transform::Canonicalize(options.canonicalization.engine());
        let (uri, transforms) = match what {
            Enveloped::Alone => (String::new(), vec![Transform::Enveloped, c14n]),
            Enveloped::Open => (String::new(), vec![Transform::OmitSignatures, c14n]),
            Enveloped::Element(id) => {
                let target = doc.find_id(id)?;
                if std::iter::once(parent)
                    .chain(doc.ancestors(parent))
                    .any(|n| n == target)
                {
                    return Err(
                        XadesError::Unsupported("a signature inside the element it signs").into(),
                    );
                }
                (format!("#{id}"), vec![c14n])
            }
        };
        let references = vec![Reference {
            uri,
            kind: None,
            transforms,
            mime: Some("text/xml".to_owned()),
            source: Source::Document,
        }];
        let id = derive_id(
            Some(doc),
            &[
                b"enveloped",
                doc.bytes(),
                &seed(signer, options),
                format!("{what:?}").as_bytes(),
            ],
        );
        let host = Host::Insert {
            doc: doc.clone(),
            position: Position::LastChild(parent),
            before: String::new(),
            after: String::new(),
        };
        Draft::new(host, id, signer, options, references)?.pending()
    }

    /// Phase 1 of a co-signature of the root signature, enveloping or detached: both go in a new
    /// root named `root`, and the new one signs what the first one signs. Detached documents are
    /// matched by `URI`.
    pub fn co_sign(
        &self,
        root: &str,
        detached: &[DetachedDocument<'_>],
        signer: Signer<'_>,
        options: &Options,
    ) -> Result<PendingSignature, Error> {
        let doc = &self.doc;
        let first = doc.root();
        if !doc.is_signature(first) {
            return Err(XadesError::Unsupported(
                "co-signing a document whose root is not a signature; sign it",
            )
            .into());
        }
        if root.is_empty()
            || root.contains(':')
            || !root.chars().enumerate().all(|(i, c)| {
                c.is_alphabetic()
                    || c == '_'
                    || (i > 0 && (c.is_alphanumeric() || c == '-' || c == '.'))
            })
        {
            return Err(XadesError::InvalidRootName(root.to_owned()).into());
        }
        let key_info = doc
            .child_elements(first, DSIG, "KeyInfo")
            .next()
            .and_then(|k| doc.element(k)?.attribute(None, "Id"))
            .map(|id| format!("#{id}"));
        let mut references = Vec::new();
        let signed_info = child(doc, first, "SignedInfo")?;
        for reference in doc.child_elements(signed_info, DSIG, "Reference") {
            let e = doc.element(reference).expect("an element");
            let uri = e.attribute(None, "URI").unwrap_or_default().to_owned();
            let kind = e.attribute(None, "Type");
            if kind == Some(SIGNED_PROPERTIES)
                || kind == Some(COUNTERSIGNED)
                || Some(&uri) == key_info.as_ref()
            {
                continue;
            }
            let mut transforms = Vec::new();
            for t in doc
                .child_elements(reference, DSIG, "Transforms")
                .flat_map(|t| doc.child_elements(t, DSIG, "Transform").collect::<Vec<_>>())
            {
                transforms.push(match xml::Transform::read(doc, t)? {
                    xml::Transform::Canonicalize(c) if c.inclusive_prefixes.is_empty() => {
                        Transform::Canonicalize(c)
                    }
                    xml::Transform::Base64 => Transform::Base64,
                    xml::Transform::OmitSignatures => Transform::OmitSignatures,
                    _ => {
                        return Err(XadesError::Unsupported(
                            "a transform of the co-signed signature",
                        )
                        .into());
                    }
                });
            }
            let mime = e
                .attribute(None, "Id")
                .and_then(|rid| mime_type(doc, first, rid))
                .unwrap_or_else(|| "application/octet-stream".to_owned());
            if uri.is_empty() || uri.starts_with('#') {
                references.push(Reference {
                    uri,
                    kind: None,
                    transforms,
                    mime: Some(mime),
                    source: Source::Document,
                });
            } else {
                let document = detached
                    .iter()
                    .find(|d| d.uri == uri)
                    .ok_or_else(|| XadesError::MissingDetached(uri.clone()))?;
                if !transforms.is_empty() {
                    return Err(
                        XadesError::Unsupported("a transform of a detached reference").into(),
                    );
                }
                references.push(detached_reference(document));
            }
        }
        let bytes = doc.bytes();
        let span = doc.node(first).span.clone();
        let mut wrapped = bytes[..span.start].to_vec();
        wrapped.extend(doc.encoding().encode(&format!("<{root}>")));
        wrapped.extend_from_slice(&bytes[span.clone()]);
        wrapped.extend(doc.encoding().encode(&format!("</{root}>")));
        wrapped.extend_from_slice(&bytes[span.end..]);
        let wrapped = xml::Document::parse(&wrapped)?;
        let id = derive_id(Some(&wrapped), &[b"co-sign", bytes, &seed(signer, options)]);
        let host = Host::Insert {
            position: Position::LastChild(wrapped.root()),
            doc: wrapped,
            before: String::new(),
            after: String::new(),
        };
        Draft::new(host, id, signer, options, references)?.pending()
    }

    /// Phase 1 of a countersignature of the signature with this `Id`, in its `CounterSignature`.
    pub fn countersign(
        &self,
        signature_id: &str,
        signer: Signer<'_>,
        options: &Options,
    ) -> Result<PendingSignature, Error> {
        let doc = &self.doc;
        let countersigned = signature(doc, signature_id)?;
        let value = child(doc, countersigned, "SignatureValue")?;
        let value_id = doc
            .element(value)
            .and_then(|e| e.attribute(None, "Id"))
            .ok_or(XadesError::SignatureValueWithoutId)?
            .to_owned();
        let (position, before, after) = unsigned_place(doc, countersigned, signature_id)?;
        check_insertion(doc, draft::scope(doc, position), false)?;
        let id = derive_id(
            Some(doc),
            &[
                b"countersign",
                doc.bytes(),
                signature_id.as_bytes(),
                &seed(signer, options),
            ],
        );
        let host = Host::Insert {
            doc: doc.clone(),
            position,
            before: format!("{before}<xades:CounterSignature Id=\"cs-{id}\">"),
            after: format!("</xades:CounterSignature>{after}"),
        };
        let references = vec![countersigned_reference(
            &value_id,
            options.canonicalization.engine(),
        )];
        Draft::new(host, id, signer, options, references)?.pending()
    }

    /// The request to time-stamp the value of the signature with this `Id`, for B-T.
    pub fn signature_time_stamp_request(
        &self,
        signature_id: &str,
        algorithm: DigestAlgorithm,
        policy: Option<ObjectIdentifier>,
        rng: &mut impl CryptoRng,
    ) -> Result<TimeStampRequest, Error> {
        let value = child(
            &self.doc,
            signature(&self.doc, signature_id)?,
            "SignatureValue",
        )?;
        let digest = draft::signature_time_stamp_digest(&self.doc, value, algorithm);
        TimeStampRequest::new(algorithm, &digest, policy, rng)
    }

    /// Adds a `SignatureTimeStamp` to the signature with this `Id`: B-B to B-T.
    pub fn add_signature_time_stamp(
        &self,
        signature_id: &str,
        token: &TimeStampToken,
    ) -> Result<Vec<u8>, Error> {
        let doc = &self.doc;
        let signed = signature(doc, signature_id)?;
        draft::check_imprint(token, doc, child(doc, signed, "SignatureValue")?)?;
        let (position, before, after) = unsigned_place(doc, signed, signature_id)?;
        let scope = draft::scope(doc, position);
        check_insertion(doc, scope, false)?;
        let der = token.to_der()?;
        let mut declarations = write::declaration(Some((doc, scope)), "ds", DSIG);
        if before.is_empty() {
            declarations.push_str(&write::declaration(Some((doc, scope)), "xades", XADES));
        }
        let id = format!("ts-{}", hex(&DigestAlgorithm::Sha256.digest(&der)[..16]));
        let stamp = write::time_stamp("SignatureTimeStamp", &id, &declarations, &der);
        Ok(doc.insert(&[(position, &format!("{before}{stamp}{after}"))])?)
    }
}

fn mime_type(doc: &xml::Document, signature: xml::NodeId, reference: &str) -> Option<String> {
    let target = format!("#{reference}");
    doc.descendants(signature)
        .filter(|&n| doc.is(n, XADES, "DataObjectFormat"))
        .find(|&n| {
            doc.element(n)
                .and_then(|e| e.attribute(None, "ObjectReference"))
                == Some(target.as_str())
        })
        .and_then(|n| doc.child_elements(n, XADES, "MimeType").next())
        .map(|m| doc.text(m))
}
