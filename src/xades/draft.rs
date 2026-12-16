//! A signature before its value: rendered, inserted, digested and canonicalized where it will be.

use rand_core::CryptoRng;

use super::properties::{data_object_properties, signature_properties};
use super::write::{
    self, COUNTERSIGNED, OBJECT, SIGNED_PROPERTIES, XADES, base64, declaration, digest_uri, escape,
    hex, signature_uri,
};
use super::{DetachedContent, DetachedDocument, Enveloping, Options, Signer, XadesError};
use crate::certificate::PublicKey;
use crate::time_stamp::{TimeStampError, TimeStampRequest, TimeStampToken};
use crate::xml::{self, DSIG, Document, NodeId, NodeSet, Position};
use crate::{
    Certificate, CommitmentType, DataToSign, DigestAlgorithm, Error, ObjectIdentifier,
    SignatureAlgorithm, SignatureValue, ecdsa,
};

const ENVELOPED: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
const FILTER2: &str = "http://www.w3.org/2002/06/xmldsig-filter2";
const BASE64: &str = "http://www.w3.org/2000/09/xmldsig#base64";

/// Where the signature goes.
#[derive(Debug, Clone)]
pub(super) enum Host {
    /// Into a document, between `before` and `after`.
    Insert {
        doc: Document,
        position: Position,
        before: String,
        after: String,
    },
    /// As the root of a new document.
    Root,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Transform {
    Enveloped,
    OmitSignatures,
    Canonicalize(xml::Canonicalization),
    Base64,
}

#[derive(Debug, Clone)]
pub(super) enum Source {
    Document,
    Octets(Vec<u8>),
    Digest(Vec<u8>),
}

#[derive(Debug, Clone)]
pub(super) struct Reference {
    pub(super) uri: String,
    pub(super) kind: Option<&'static str>,
    pub(super) transforms: Vec<Transform>,
    /// `None` for a countersigned signature value, which has no `DataObjectFormat`.
    pub(super) mime: Option<String>,
    pub(super) source: Source,
}

#[derive(Debug, Clone)]
pub(super) struct Draft {
    pub(super) host: Host,
    pub(super) id: String,
    pub(super) certificate: Certificate,
    pub(super) chain: Vec<Certificate>,
    pub(super) algorithm: SignatureAlgorithm,
    pub(super) c14n: xml::Canonicalization,
    pub(super) references: Vec<Reference>,
    pub(super) sign_key_info: bool,
    pub(super) signature_properties: String,
    pub(super) commitment: Option<CommitmentType>,
    pub(super) objects: String,
    pub(super) content_time_stamps: Vec<String>,
    pub(super) ds: String,
    pub(super) xades: String,
}

/// Phase 1 done: the data to sign, waiting for its signature value.
#[derive(Debug, Clone)]
pub struct PendingSignature {
    draft: Draft,
    digests: Vec<Vec<u8>>,
    data_to_sign: Vec<DataToSign>,
    /// What a content time stamp covers, `None` if a reference was given as a digest.
    content: Option<Vec<u8>>,
}

/// An `Id` stem from a digest of the inputs, unused in `doc`.
pub(super) fn derive_id(doc: Option<&Document>, parts: &[&[u8]]) -> String {
    let mut counter = 0u32;
    loop {
        let counter_bytes = counter.to_be_bytes();
        let mut all = parts.to_vec();
        all.push(&counter_bytes);
        let id = format!(
            "id-{}",
            hex(&DigestAlgorithm::Sha256.digest_parts(&all)[..16])
        );
        let used = doc.is_some_and(|doc| {
            doc.descendants(Document::document_node())
                .filter_map(|n| doc.element(n))
                .any(|e| e.identifiers().any(|v| v.contains(&id)))
        });
        if !used {
            return id;
        }
        counter += 1;
    }
}

pub(super) fn seed(signer: Signer<'_>, options: &Options) -> Vec<u8> {
    format!(
        "{:?}{}{:?}{options:?}",
        signer.certificate,
        signer.time.to_xml(),
        signer.algorithm
    )
    .into_bytes()
}

impl Draft {
    /// A draft with the signed properties of `signer` and `options`.
    pub(super) fn new(
        host: Host,
        id: String,
        signer: Signer<'_>,
        options: &Options,
        references: Vec<Reference>,
    ) -> Result<Self, Error> {
        signature_uri(signer.algorithm)?;
        value_shape(signer.certificate, signer.algorithm)?;
        let digest = signer.algorithm.digest_algorithm();
        let scope = match &host {
            Host::Insert { doc, position, .. } => Some((doc, scope(doc, *position))),
            Host::Root => None,
        };
        let wrapped =
            matches!(&host, Host::Insert { before, .. } if before.contains("xmlns:xades="));
        Ok(Self {
            ds: declaration(scope, "ds", DSIG),
            xades: if wrapped {
                String::new()
            } else {
                declaration(scope, "xades", XADES)
            },
            host,
            id,
            certificate: signer.certificate.clone(),
            chain: options.chain.clone(),
            algorithm: signer.algorithm,
            c14n: options.canonicalization.engine(),
            references,
            sign_key_info: options.sign_key_info,
            signature_properties: signature_properties(signer, digest, options)?,
            commitment: options.commitment,
            objects: String::new(),
            content_time_stamps: Vec::new(),
        })
    }

    fn digest(&self) -> DigestAlgorithm {
        self.algorithm.digest_algorithm()
    }

    fn reference_id(&self, index: usize) -> String {
        format!("r-{}-{}", self.id, index + 1)
    }

    fn key_info_id(&self) -> String {
        format!("keyinfo-{}", self.id)
    }

    fn render(&self, digests: &[Vec<u8>], value: &str) -> Result<String, Error> {
        use der::Encode;
        let id = &self.id;
        let digest = self.digest();
        let mut refs = String::new();
        let mut formats = Vec::new();
        let mut index = 0;
        let mut push = |uri: &str,
                        rid: Option<String>,
                        kind: Option<&str>,
                        transforms: &[Transform]| {
            refs.push_str("<ds:Reference");
            if let Some(rid) = rid {
                refs.push_str(&format!(" Id=\"{rid}\""));
            }
            if let Some(kind) = kind {
                refs.push_str(&format!(" Type=\"{kind}\""));
            }
            refs.push_str(&format!(" URI=\"{}\">", escape(uri)));
            if !transforms.is_empty() {
                refs.push_str("<ds:Transforms>");
                for t in transforms {
                    refs.push_str(&render_transform(t));
                }
                refs.push_str("</ds:Transforms>");
            }
            let value = digests.get(index).map(Vec::as_slice).unwrap_or_default();
            refs.push_str(&format!(
                "<ds:DigestMethod Algorithm=\"{}\"/><ds:DigestValue>{}</ds:DigestValue></ds:Reference>",
                digest_uri(digest),
                base64(value)
            ));
            index += 1;
        };
        for (i, r) in self.references.iter().enumerate() {
            let rid = self.reference_id(i);
            if let Some(mime) = &r.mime {
                formats.push((rid.clone(), mime.clone()));
            }
            push(&r.uri, Some(rid), r.kind, &r.transforms);
        }
        let exclusive = [Transform::Canonicalize(write::exclusive())];
        if self.sign_key_info {
            let rid = format!("r-{}", self.key_info_id());
            formats.push((rid.clone(), "text/xml".to_owned()));
            push(
                &format!("#{}", self.key_info_id()),
                Some(rid),
                None,
                &exclusive,
            );
        }
        push(
            &format!("#xades-{id}"),
            None,
            Some(SIGNED_PROPERTIES),
            &exclusive,
        );
        let mut certificates = String::new();
        for c in std::iter::once(&self.certificate).chain(&self.chain) {
            certificates.push_str(&format!(
                "<ds:X509Certificate>{}</ds:X509Certificate>",
                base64(&c.inner().to_der()?)
            ));
        }
        let key_info_id = if self.sign_key_info {
            format!(" Id=\"{}\"", self.key_info_id())
        } else {
            String::new()
        };
        let data_objects =
            data_object_properties(&formats, self.commitment, &self.content_time_stamps)?;
        Ok(format!(
            "<ds:Signature{ds} Id=\"{id}\"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm=\"{c14n}\"/>\
             <ds:SignatureMethod Algorithm=\"{method}\"/>{refs}</ds:SignedInfo>\
             <ds:SignatureValue Id=\"value-{id}\">{value}</ds:SignatureValue>\
             <ds:KeyInfo{key_info_id}><ds:X509Data>{certificates}</ds:X509Data></ds:KeyInfo>\
             <ds:Object><xades:QualifyingProperties{xades} Target=\"#{id}\">\
             <xades:SignedProperties Id=\"xades-{id}\">{properties}{data_objects}</xades:SignedProperties>\
             </xades:QualifyingProperties></ds:Object>{objects}</ds:Signature>",
            ds = self.ds,
            c14n = self.c14n.uri(),
            method = signature_uri(self.algorithm)?,
            xades = self.xades,
            properties = self.signature_properties,
            objects = self.objects,
        ))
    }

    fn assemble(&self, signature: &str) -> Result<Vec<u8>, Error> {
        Ok(match &self.host {
            Host::Insert {
                doc,
                position,
                before,
                after,
            } => doc.insert(&[(*position, &format!("{before}{signature}{after}"))])?,
            Host::Root => {
                format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n{signature}").into_bytes()
            }
        })
    }

    pub(super) fn pending(self) -> Result<PendingSignature, Error> {
        let digest = self.digest();
        let placeholder = Document::parse(&self.assemble(&self.render(&[], "")?)?)?;
        let signature = placeholder.find_id(&self.id)?;
        let signed_info = child(&placeholder, signature, "SignedInfo")?;
        let nodes: Vec<NodeId> = placeholder
            .child_elements(signed_info, DSIG, "Reference")
            .collect();
        let mut digests = Vec::new();
        let mut content = Some(Vec::new());
        for (i, &node) in nodes.iter().enumerate() {
            let source = self
                .references
                .get(i)
                .map_or(&Source::Document, |r| &r.source);
            let octets = match source {
                Source::Document => Some(xml::reference_octets(&placeholder, node)?),
                Source::Octets(bytes) => Some(bytes.clone()),
                Source::Digest(value) => {
                    digest.check_length(value)?;
                    digests.push(value.clone());
                    content = None;
                    continue;
                }
            };
            let octets = octets.expect("set above");
            if i + 1 < nodes.len() {
                if let Some(content) = &mut content {
                    content.extend_from_slice(&octets);
                }
            }
            digests.push(digest.digest(&octets));
        }
        let rendered = Document::parse(&self.assemble(&self.render(&digests, "")?)?)?;
        let signature = rendered.find_id(&self.id)?;
        let signed_info = child(&rendered, signature, "SignedInfo")?;
        let bytes = rendered.canonicalize(&NodeSet::subtree(signed_info), &self.c14n);
        Ok(PendingSignature {
            data_to_sign: vec![DataToSign::new(bytes, self.algorithm)],
            draft: self,
            digests,
            content,
        })
    }
}

fn render_transform(transform: &Transform) -> String {
    match transform {
        Transform::Enveloped => format!("<ds:Transform Algorithm=\"{ENVELOPED}\"/>"),
        Transform::OmitSignatures => format!(
            "<ds:Transform Algorithm=\"{FILTER2}\"><dsig-filter2:XPath xmlns:dsig-filter2=\"{FILTER2}\" \
             Filter=\"subtract\">/descendant::ds:Signature</dsig-filter2:XPath></ds:Transform>"
        ),
        Transform::Canonicalize(c) => format!("<ds:Transform Algorithm=\"{}\"/>", c.uri()),
        Transform::Base64 => format!("<ds:Transform Algorithm=\"{BASE64}\"/>"),
    }
}

/// The element the text goes in.
pub(super) fn scope(doc: &Document, position: Position) -> NodeId {
    match position {
        Position::FirstChild(e) | Position::LastChild(e) => e,
        Position::Before(n) | Position::After(n) => doc.parent(n).expect("not the document"),
    }
}

pub(super) fn child(doc: &Document, parent: NodeId, local: &'static str) -> Result<NodeId, Error> {
    doc.child_elements(parent, DSIG, local)
        .next()
        .ok_or_else(|| XadesError::Xml(format!("no ds:{local}")).into())
}

/// The modulus length of an RSA key, or the order length of an EC key.
fn value_shape(
    certificate: &Certificate,
    algorithm: SignatureAlgorithm,
) -> Result<(bool, usize), Error> {
    match (algorithm, certificate.public_key()?) {
        (
            SignatureAlgorithm::RsaPkcs1v15(_) | SignatureAlgorithm::RsaPss(_),
            PublicKey::Rsa { modulus_len },
        ) => Ok((false, modulus_len)),
        (SignatureAlgorithm::Ecdsa(_), PublicKey::Ec { curve }) => Ok((true, curve.order_len())),
        (SignatureAlgorithm::Ecdsa(_), PublicKey::UnsupportedCurve(curve)) => {
            Err(Error::UnsupportedCurve { curve })
        }
        (_, key) => Err(Error::AlgorithmMismatch {
            algorithm,
            key: key.name(),
        }),
    }
}

impl PendingSignature {
    /// The `Id` of the signature being made.
    #[must_use]
    pub fn signature_id(&self) -> &str {
        &self.draft.id
    }

    /// The data to sign, one signature value.
    #[must_use]
    pub fn data_to_sign(&self) -> &[DataToSign] {
        &self.data_to_sign
    }

    /// The request to time-stamp the content before signing (`AllDataObjectsTimeStamp`).
    pub fn content_time_stamp_request(
        &self,
        algorithm: DigestAlgorithm,
        policy: Option<ObjectIdentifier>,
        rng: &mut impl CryptoRng,
    ) -> Result<TimeStampRequest, Error> {
        let content = self
            .content
            .as_ref()
            .ok_or(XadesError::ContentTimeStampNeedsContent)?;
        TimeStampRequest::new(algorithm, &algorithm.digest(content), policy, rng)
    }

    /// Adds an `AllDataObjectsTimeStamp`, which changes the data to sign.
    pub fn add_content_time_stamp(self, token: &TimeStampToken) -> Result<Self, Error> {
        let content = self
            .content
            .as_ref()
            .ok_or(XadesError::ContentTimeStampNeedsContent)?;
        if !token.imprint().covers(content) {
            return Err(Error::ContentTimeStampMismatch);
        }
        let mut draft = self.draft;
        let id = format!("ts-{}-{}", draft.id, draft.content_time_stamps.len() + 1);
        let stamp = write::time_stamp("AllDataObjectsTimeStamp", &id, "", &token.to_der()?);
        draft.content_time_stamps.push(stamp);
        draft.pending()
    }

    /// Phase 2: the signed XML with the signature value.
    pub fn complete(self, values: &[SignatureValue]) -> Result<Vec<u8>, Error> {
        let [value] = values else {
            return Err(Error::SignatureValueCount {
                expected: 1,
                actual: values.len(),
            });
        };
        let bytes = value.as_bytes();
        let value = match value_shape(&self.draft.certificate, self.draft.algorithm)? {
            (true, order_len) => ecdsa::to_raw(bytes, order_len)?,
            (false, modulus_len) if bytes.len() != modulus_len => {
                return Err(Error::SignatureValueLength {
                    expected: modulus_len,
                    actual: bytes.len(),
                });
            }
            (false, _) => bytes.to_vec(),
        };
        let out = self
            .draft
            .assemble(&self.draft.render(&self.digests, &base64(&value))?)?;
        Document::parse(&out)?;
        Ok(out)
    }
}

/// Phase 1 of an enveloping signature.
pub(super) fn enveloping(
    content: Enveloping<'_>,
    signer: Signer<'_>,
    options: &Options,
) -> Result<PendingSignature, Error> {
    let (bytes, object, reference) = match content {
        Enveloping::Binary { bytes, mime_type } => (
            bytes,
            base64(bytes),
            (vec![Transform::Base64], mime_type.to_owned()),
        ),
        Enveloping::Xml(bytes) => {
            let doc = Document::parse(bytes)?;
            (
                bytes,
                doc.source_text(doc.root()),
                (
                    vec![Transform::Canonicalize(options.canonicalization.engine())],
                    "text/xml".to_owned(),
                ),
            )
        }
    };
    let id = derive_id(None, &[b"enveloping", bytes, &seed(signer, options)]);
    let object_id = format!("o-{id}");
    let references = vec![Reference {
        uri: format!("#{object_id}"),
        kind: Some(OBJECT),
        transforms: reference.0,
        mime: Some(reference.1),
        source: Source::Document,
    }];
    let mut draft = Draft::new(Host::Root, id, signer, options, references)?;
    draft.objects = format!("<ds:Object Id=\"{object_id}\">{object}</ds:Object>");
    draft.pending()
}

pub(super) fn detached_reference(document: &DetachedDocument<'_>) -> Reference {
    Reference {
        uri: document.uri.to_owned(),
        kind: None,
        transforms: Vec::new(),
        mime: Some(document.mime_type.to_owned()),
        source: match document.content {
            DetachedContent::Bytes(bytes) => Source::Octets(bytes.to_vec()),
            DetachedContent::Digest(digest) => Source::Digest(digest.to_vec()),
        },
    }
}

/// Phase 1 of a detached signature.
pub(super) fn detached(
    documents: &[DetachedDocument<'_>],
    signer: Signer<'_>,
    options: &Options,
) -> Result<PendingSignature, Error> {
    let references: Vec<Reference> = documents.iter().map(detached_reference).collect();
    let mut parts: Vec<Vec<u8>> = vec![b"detached".to_vec(), seed(signer, options)];
    for r in &references {
        parts.push(r.uri.clone().into_bytes());
        if let Source::Octets(b) | Source::Digest(b) = &r.source {
            parts.push(b.clone());
        }
    }
    let parts: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
    let id = derive_id(None, &parts);
    Draft::new(Host::Root, id, signer, options, references)?.pending()
}

pub(super) fn countersigned_reference(value_id: &str, c14n: xml::Canonicalization) -> Reference {
    Reference {
        uri: format!("#{value_id}"),
        kind: Some(COUNTERSIGNED),
        transforms: vec![Transform::Canonicalize(c14n)],
        mime: None,
        source: Source::Document,
    }
}

pub(super) fn signature_time_stamp_digest(
    doc: &Document,
    value: NodeId,
    algorithm: DigestAlgorithm,
) -> Vec<u8> {
    algorithm.digest(&doc.canonicalize(&NodeSet::subtree(value), &write::exclusive()))
}

pub(super) fn check_imprint(
    token: &TimeStampToken,
    doc: &Document,
    value: NodeId,
) -> Result<(), Error> {
    let canonical = doc.canonicalize(&NodeSet::subtree(value), &write::exclusive());
    if token.imprint().covers(&canonical) {
        Ok(())
    } else {
        Err(TimeStampError::ImprintMismatch.into())
    }
}
