//! A `ds:Signature` at B-B: written, canonicalized where it stands, and completed in phase 2.

use std::fmt::Write as _;

use der::Encode;

use base64ct::{Base64, Encoding};

use super::{Options, uri};
use crate::signing::{ValueShape, value_shape};
use crate::xml::{self, DSIG, NodeSet};
use crate::{
    Certificate, DataToSign, DigestAlgorithm, Error, SignatureAlgorithm, SignatureValue,
    SigningTime, ecdsa,
};

const DECLARATION: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n";

/// What the signer brings to every signature.
pub(super) struct Signer<'a> {
    pub(super) certificate: &'a Certificate,
    pub(super) algorithm: SignatureAlgorithm,
    pub(super) time: SigningTime,
    pub(super) options: &'a Options,
}

pub(super) enum Transform {
    Base64,
    /// The signature's canonicalization of what rades writes; the digest is filled in once the
    /// target stands in the document.
    Canonicalization,
}

/// A `ds:Reference` to a signed data object, with its digest already computed.
pub(super) struct Reference {
    pub(super) uri: String,
    pub(super) kind: Option<&'static str>,
    pub(super) transforms: Vec<Transform>,
    pub(super) digest: Vec<u8>,
    pub(super) mime_type: String,
}

/// A signature without its value, as the root of a new document.
pub(super) struct Draft<'a> {
    pub(super) id: String,
    pub(super) signer: Signer<'a>,
    pub(super) references: Vec<Reference>,
    /// `ds:Object` elements after the qualifying properties.
    pub(super) objects: String,
    /// `DataObjectFormat` of what the references inside a `ds:Manifest` point at: reference `Id`
    /// and MIME type.
    pub(super) member_formats: Vec<(String, String)>,
}

/// Phase 1 done: the data to sign, waiting for its signature value.
#[derive(Debug, Clone)]
pub struct PendingSignature {
    data_to_sign: Vec<DataToSign>,
    shape: ValueShape,
    /// The document up to the signature value, and from it on.
    head: String,
    tail: String,
}

/// An `Id` stem derived from the signing inputs, so the same inputs give the same bytes.
pub(super) fn derive_id(parts: &[&[u8]]) -> String {
    let lengths: Vec<[u8; 8]> = parts
        .iter()
        .map(|p| (p.len() as u64).to_be_bytes())
        .collect();
    let framed: Vec<&[u8]> = parts
        .iter()
        .zip(&lengths)
        .flat_map(|(part, length)| [length.as_slice(), part])
        .collect();
    let digest = DigestAlgorithm::Sha256.digest_parts(&framed);
    digest[..16].iter().fold(String::from("id-"), |mut id, b| {
        let _ = write!(id, "{b:02x}");
        id
    })
}

/// Text or attribute value escaped as canonical XML writes it.
pub(super) fn escape(text: &str, attribute: bool) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' if !attribute => out.push_str("&gt;"),
            '"' if attribute => out.push_str("&quot;"),
            '\t' if attribute => out.push_str("&#x9;"),
            '\n' if attribute => out.push_str("&#xA;"),
            '\r' => out.push_str("&#xD;"),
            c => out.push(c),
        }
    }
    out
}

pub(super) fn digest_element(algorithm: DigestAlgorithm, value: &[u8]) -> String {
    format!(
        "<ds:DigestMethod Algorithm=\"{}\"></ds:DigestMethod><ds:DigestValue>{}</ds:DigestValue>",
        uri::digest(algorithm),
        Base64::encode_string(value)
    )
}

fn transform(algorithm: &str) -> String {
    format!("<ds:Transform Algorithm=\"{algorithm}\"></ds:Transform>")
}

impl Draft<'_> {
    fn digest(&self) -> DigestAlgorithm {
        self.signer.algorithm.digest_algorithm()
    }

    fn c14n(&self) -> Result<xml::Canonicalization, Error> {
        self.signer.options.written_canonicalization()
    }

    fn reference_id(&self, index: usize) -> String {
        format!("r-{}-{}", self.id, index + 1)
    }

    fn signed_properties(&self) -> Result<String, Error> {
        let mut commitments = String::new();
        for uri in self.signer.options.commitment_uris()? {
            let _ = write!(
                commitments,
                "<xades:CommitmentTypeIndication><xades:CommitmentTypeId><xades:Identifier>{}\
                 </xades:Identifier></xades:CommitmentTypeId><xades:AllSignedDataObjects>\
                 </xades:AllSignedDataObjects></xades:CommitmentTypeIndication>",
                escape(uri, false)
            );
        }
        let certificate = self.signer.certificate.inner().to_der()?;
        let mut formats = String::new();
        for (i, r) in self.references.iter().enumerate() {
            let _ = write!(
                formats,
                "<xades:DataObjectFormat ObjectReference=\"#{}\"><xades:MimeType>{}\
                 </xades:MimeType></xades:DataObjectFormat>",
                self.reference_id(i),
                escape(&r.mime_type, false)
            );
        }
        for (id, mime_type) in &self.member_formats {
            let _ = write!(
                formats,
                "<xades:DataObjectFormat ObjectReference=\"#{id}\"><xades:MimeType>{}\
                 </xades:MimeType></xades:DataObjectFormat>",
                escape(mime_type, false)
            );
        }
        Ok(format!(
            "<xades:SignedProperties Id=\"xades-{id}\"><xades:SignedSignatureProperties>\
             <xades:SigningTime>{time}</xades:SigningTime><xades:SigningCertificateV2><xades:Cert>\
             <xades:CertDigest>{certificate}</xades:CertDigest></xades:Cert>\
             </xades:SigningCertificateV2></xades:SignedSignatureProperties>\
             <xades:SignedDataObjectProperties>{formats}{commitments}</xades:SignedDataObjectProperties>\
             </xades:SignedProperties>",
            id = self.id,
            time = self.signer.time.to_xml(),
            certificate = digest_element(self.digest(), &self.digest().digest(&certificate)),
        ))
    }

    fn signed_info(&self, properties_digest: &[u8]) -> Result<String, Error> {
        let c14n = self.c14n()?.uri();
        let mut out = format!(
            "<ds:SignedInfo><ds:CanonicalizationMethod Algorithm=\"{c14n}\">\
             </ds:CanonicalizationMethod><ds:SignatureMethod Algorithm=\"{}\"></ds:SignatureMethod>",
            uri::signature(self.signer.algorithm)?
        );
        for (i, r) in self.references.iter().enumerate() {
            let _ = write!(out, "<ds:Reference Id=\"{}\"", self.reference_id(i));
            if let Some(kind) = r.kind {
                let _ = write!(out, " Type=\"{kind}\"");
            }
            let _ = write!(out, " URI=\"{}\">", escape(&r.uri, true));
            if !r.transforms.is_empty() {
                out.push_str("<ds:Transforms>");
                for t in &r.transforms {
                    out.push_str(&transform(match t {
                        Transform::Base64 => uri::BASE64,
                        Transform::Canonicalization => c14n,
                    }));
                }
                out.push_str("</ds:Transforms>");
            }
            out.push_str(&digest_element(self.digest(), &r.digest));
            out.push_str("</ds:Reference>");
        }
        let _ = write!(
            out,
            "<ds:Reference Type=\"{}\" URI=\"#xades-{}\"><ds:Transforms>{}</ds:Transforms>{}\
             </ds:Reference></ds:SignedInfo>",
            uri::SIGNED_PROPERTIES,
            self.id,
            transform(c14n),
            digest_element(self.digest(), properties_digest)
        );
        Ok(out)
    }

    /// The document, split around the signature value.
    fn render(&self, signed_info: &str, properties: &str) -> Result<(String, String), Error> {
        let certificate = Base64::encode_string(&self.signer.certificate.inner().to_der()?);
        let id = &self.id;
        Ok((
            format!(
                "{DECLARATION}<ds:Signature xmlns:ds=\"{DSIG}\" Id=\"{id}\">{signed_info}\
                 <ds:SignatureValue Id=\"value-{id}\">"
            ),
            format!(
                "</ds:SignatureValue><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{certificate}\
                 </ds:X509Certificate></ds:X509Data></ds:KeyInfo><ds:Object>\
                 <xades:QualifyingProperties xmlns:xades=\"{xades}\" Target=\"#{id}\">{properties}\
                 </xades:QualifyingProperties></ds:Object>{objects}</ds:Signature>",
                xades = uri::XADES,
                objects = self.objects,
            ),
        ))
    }

    /// Canonicalizes the signed properties and then `ds:SignedInfo` where they stand.
    pub(super) fn pending(mut self) -> Result<PendingSignature, Error> {
        let shape = value_shape(self.signer.certificate, self.signer.algorithm)?;
        let c14n = self.c14n()?;
        let properties = self.signed_properties()?;
        let placeholder = self.signed_info(&[])?;
        let (head, tail) = self.render(&placeholder, &properties)?;
        let document = xml::Document::parse(format!("{head}{tail}").as_bytes())?;
        let node_of = |id: &str| {
            document
                .elements()
                .find(|&e| {
                    document
                        .element(e)
                        .is_some_and(|e| e.identifiers().any(|v| v == id))
                })
                .expect("the target was just written")
        };
        let node = node_of(&format!("xades-{}", self.id));
        let properties_digest = self
            .digest()
            .digest(&document.canonicalize(&NodeSet::subtree(node), &c14n));
        let digest_algorithm = self.digest();
        for reference in &mut self.references {
            if matches!(
                reference.transforms.as_slice(),
                [Transform::Canonicalization]
            ) {
                let target = reference.uri.trim_start_matches('#');
                reference.digest = digest_algorithm
                    .digest(&document.canonicalize(&NodeSet::subtree(node_of(target)), &c14n));
            }
        }
        let signed_info = self.signed_info(&properties_digest)?;
        let (head, tail) = self.render(&signed_info, &properties)?;
        let document = xml::Document::parse(format!("{head}{tail}").as_bytes())?;
        let node = document
            .child(document.root(), DSIG, "SignedInfo")
            .expect("the signed info was just written");
        let bytes = document.canonicalize(&NodeSet::subtree(node), &c14n);
        Ok(PendingSignature {
            data_to_sign: vec![DataToSign::new(bytes, self.signer.algorithm)],
            shape,
            head,
            tail,
        })
    }
}

impl PendingSignature {
    /// The data to sign, one signature value.
    #[must_use]
    pub fn data_to_sign(&self) -> &[DataToSign] {
        &self.data_to_sign
    }

    /// Phase 2: the whole XML with the signature value; an ECDSA value is written as `r ‖ s`.
    ///
    /// # Errors
    /// [`Error::SignatureValueCount`], [`Error::SignatureValueLength`] or
    /// [`Error::InvalidEcdsaSignature`] if the value has the wrong shape.
    pub fn complete(self, values: &[SignatureValue]) -> Result<Vec<u8>, Error> {
        let [value] = values else {
            return Err(Error::SignatureValueCount {
                expected: 1,
                actual: values.len(),
            });
        };
        self.shape.check(value)?;
        let raw = match self.shape {
            ValueShape::Ecdsa { order_len } => ecdsa::to_raw(value.as_bytes(), order_len)?,
            ValueShape::Rsa { .. } => value.as_bytes().to_vec(),
        };
        Ok(format!("{}{}{}", self.head, Base64::encode_string(&raw), self.tail).into_bytes())
    }
}
