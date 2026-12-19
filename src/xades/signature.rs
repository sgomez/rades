//! A `ds:Signature` at B-B: written, canonicalized where it stands, and completed in phase 2.

#[cfg(test)]
mod tests;

use std::fmt::Write as _;

use der::Encode;

use base64ct::{Base64, Encoding};

use super::{Options, uri};
use crate::signing::{ValueShape, value_shape};
use crate::xml::{self, DSIG, NodeId, NodeSet, Splice};
use crate::{
    Certificate, DataToSign, DigestAlgorithm, Error, SignatureAlgorithm, SignatureValue,
    SigningTime, ecdsa,
};

pub(super) const DECLARATION: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n";

/// What the signer brings to every signature.
#[derive(Debug, Clone)]
pub(super) struct Signer {
    pub(super) certificate: Certificate,
    pub(super) algorithm: SignatureAlgorithm,
    pub(super) time: SigningTime,
    pub(super) options: Options,
}

#[derive(Debug, Clone)]
pub(super) enum Transform {
    Base64,
    Enveloped,
    /// XPath Filter 2.0 subtracting `/descendant::ds:Signature`.
    SubtractSignatures,
    Canonicalize(xml::Canonicalization),
}

/// A `ds:Reference` to a signed data object.
#[derive(Debug, Clone)]
pub(super) struct Reference {
    pub(super) uri: String,
    pub(super) kind: Option<&'static str>,
    pub(super) transforms: Vec<Transform>,
    /// `None` when computed from the document once the signature stands in it.
    pub(super) digest: Option<Vec<u8>>,
    /// `None` for a countersigned `ds:SignatureValue`, which has no `DataObjectFormat`.
    pub(super) mime_type: Option<String>,
    /// What the transforms yield; none for an object known by its digest alone.
    pub(super) output: Option<Vec<u8>>,
}

/// A signature without its value, and where it goes.
#[derive(Debug, Clone)]
pub(super) struct Draft {
    pub(super) id: String,
    pub(super) signer: Signer,
    pub(super) references: Vec<Reference>,
    /// `ds:Object` elements after the qualifying properties.
    pub(super) objects: String,
    pub(super) splice: Splice,
    /// The DER of the `AllDataObjectsTimeStamp` token.
    pub(super) content_time_stamp: Option<Vec<u8>>,
    /// The positions and the DER token of each `IndividualDataObjectsTimeStamp`, in order.
    pub(super) individual_time_stamps: Vec<(Vec<usize>, Vec<u8>)>,
}

/// Phase 1 done: the data to sign, waiting for the signature values.
#[derive(Debug, Clone)]
pub struct PendingSignature {
    /// One for each value, in the order of the data to sign.
    pub(super) parts: Vec<Part>,
    data_to_sign: Vec<DataToSign>,
}

/// A signature of a [`PendingSignature`], waiting for its value.
#[derive(Debug, Clone)]
pub(super) struct Part {
    pub(super) draft: Draft,
    shape: ValueShape,
    /// The canonical `ds:KeyInfo` when it is signed.
    pub(super) key_info: Option<Vec<u8>>,
    /// The signature up to its value, and from it on.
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
pub(crate) fn escape(text: &str, attribute: bool) -> String {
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

/// An unsigned big-endian integer in decimal.
fn decimal(bytes: &[u8]) -> String {
    let mut digits = vec![0u8];
    for &byte in bytes {
        let mut carry = u32::from(byte);
        for digit in &mut digits {
            let value = u32::from(*digit) * 256 + carry;
            *digit = u8::try_from(value % 10).expect("a digit");
            carry = value / 10;
        }
        while carry > 0 {
            digits.push(u8::try_from(carry % 10).expect("a digit"));
            carry /= 10;
        }
    }
    while digits.len() > 1 && digits.last() == Some(&0) {
        digits.pop();
    }
    digits.iter().rev().map(|d| char::from(b'0' + d)).collect()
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

impl Transform {
    fn render(&self) -> String {
        match self {
            Self::Base64 => transform(uri::BASE64),
            Self::Enveloped => transform(uri::ENVELOPED),
            Self::SubtractSignatures => format!(
                "<ds:Transform Algorithm=\"{f}\"><dsig-filter2:XPath xmlns:dsig-filter2=\"{f}\" \
                 Filter=\"subtract\">/descendant::ds:Signature</dsig-filter2:XPath></ds:Transform>",
                f = uri::FILTER2
            ),
            Self::Canonicalize(c14n) => transform(c14n.uri()),
        }
    }
}

/// The element with the identifier `id`, which rades just wrote.
fn written(document: &xml::Document, id: &str) -> NodeId {
    document.identifiers()[id].expect("rades writes each identifier once")
}

impl Draft {
    fn digest(&self) -> Result<DigestAlgorithm, Error> {
        self.signer.algorithm.digest_in("XAdES")
    }

    pub(super) fn c14n(&self) -> Result<xml::Canonicalization, Error> {
        self.signer.options.written_canonicalization()
    }

    pub(super) fn reference_id(&self, index: usize) -> String {
        format!("r-{}-{}", self.id, index + 1)
    }

    fn key_info_id(&self) -> String {
        format!("key-{}", self.id)
    }

    fn key_info_reference_id(&self) -> String {
        format!("r-key-{}", self.id)
    }

    fn signed_properties(&self) -> Result<String, Error> {
        let mut commitments = String::new();
        for (uri, positions) in self.signer.options.commitments(self.references.len())? {
            let scope = if positions.is_empty() {
                String::from("<xades:AllSignedDataObjects></xades:AllSignedDataObjects>")
            } else {
                positions.iter().fold(String::new(), |mut out, &position| {
                    let _ = write!(
                        out,
                        "<xades:ObjectReference>#{}</xades:ObjectReference>",
                        self.reference_id(position)
                    );
                    out
                })
            };
            let _ = write!(
                commitments,
                "<xades:CommitmentTypeIndication><xades:CommitmentTypeId><xades:Identifier>{}\
                 </xades:Identifier></xades:CommitmentTypeId>{scope}\
                 </xades:CommitmentTypeIndication>",
                escape(uri, false)
            );
        }
        let mut stamp = String::new();
        if let Some(token) = &self.content_time_stamp {
            let _ = write!(
                stamp,
                "<xades:AllDataObjectsTimeStamp Id=\"time-stamp-{id}\"><ds:CanonicalizationMethod \
                 Algorithm=\"{}\"></ds:CanonicalizationMethod><xades:EncapsulatedTimeStamp \
                 Id=\"time-stamp-token-{id}\">{}</xades:EncapsulatedTimeStamp>\
                 </xades:AllDataObjectsTimeStamp>",
                self.c14n()?.uri(),
                Base64::encode_string(token),
                id = self.id
            );
        }
        stamp.push_str(&self.individual_time_stamps()?);
        let certificate = self.signer.certificate.inner().to_der()?;
        let mut formats = String::new();
        for (i, r) in self.references.iter().enumerate() {
            if let Some(mime_type) = &r.mime_type {
                let _ = write!(
                    formats,
                    "<xades:DataObjectFormat ObjectReference=\"#{}\"><xades:MimeType>{}\
                     </xades:MimeType></xades:DataObjectFormat>",
                    self.reference_id(i),
                    escape(mime_type, false)
                );
            }
        }
        if self.signer.options.signs_key_info() {
            let _ = write!(
                formats,
                "<xades:DataObjectFormat ObjectReference=\"#{}\"><xades:MimeType>text/xml\
                 </xades:MimeType></xades:DataObjectFormat>",
                self.key_info_reference_id()
            );
        }
        let digest = digest_element(self.digest()?, &self.digest()?.digest(&certificate));
        let signing_certificate = if self.signer.options.is_age() {
            let tbs = self.signer.certificate.inner().tbs_certificate();
            format!(
                "<xades:SigningCertificate><xades:Cert><xades:CertDigest>{digest}\
                 </xades:CertDigest><xades:IssuerSerial><ds:X509IssuerName>{}\
                 </ds:X509IssuerName><ds:X509SerialNumber>{}</ds:X509SerialNumber>\
                 </xades:IssuerSerial></xades:Cert></xades:SigningCertificate>",
                escape(&tbs.issuer().to_string(), false),
                decimal(tbs.serial_number().as_bytes())
            )
        } else {
            format!(
                "<xades:SigningCertificateV2><xades:Cert><xades:CertDigest>{digest}\
                 </xades:CertDigest></xades:Cert></xades:SigningCertificateV2>"
            )
        };
        Ok(format!(
            "<xades:SignedProperties Id=\"xades-{id}\"><xades:SignedSignatureProperties>\
             <xades:SigningTime>{time}</xades:SigningTime>{signing_certificate}{policy}{signer}\
             </xades:SignedSignatureProperties>{objects}</xades:SignedProperties>",
            id = self.id,
            objects = if formats.is_empty() && commitments.is_empty() && stamp.is_empty() {
                String::new()
            } else {
                format!(
                    "<xades:SignedDataObjectProperties>{formats}{commitments}{stamp}\
                     </xades:SignedDataObjectProperties>"
                )
            },
            policy = self.signer.options.policy_property()?,
            signer = self.signer.options.signer_properties()?,
            time = self.signer.time.to_xml(),
        ))
    }

    fn signed_info(
        &self,
        digests: &[Vec<u8>],
        properties_digest: &[u8],
        key_info_digest: &[u8],
    ) -> Result<String, Error> {
        let c14n = self.c14n()?.uri();
        let mut out = format!(
            "<ds:SignedInfo><ds:CanonicalizationMethod Algorithm=\"{c14n}\">\
             </ds:CanonicalizationMethod><ds:SignatureMethod Algorithm=\"{}\"></ds:SignatureMethod>",
            uri::signature(self.signer.algorithm)?
        );
        for (i, (r, digest)) in self.references.iter().zip(digests).enumerate() {
            let _ = write!(out, "<ds:Reference Id=\"{}\"", self.reference_id(i));
            if let Some(kind) = r.kind {
                let _ = write!(out, " Type=\"{kind}\"");
            }
            let _ = write!(out, " URI=\"{}\">", escape(&r.uri, true));
            if !r.transforms.is_empty() {
                out.push_str("<ds:Transforms>");
                for t in &r.transforms {
                    out.push_str(&t.render());
                }
                out.push_str("</ds:Transforms>");
            }
            out.push_str(&digest_element(self.digest()?, digest));
            out.push_str("</ds:Reference>");
        }
        if self.signer.options.signs_key_info() {
            let _ = write!(
                out,
                "<ds:Reference Id=\"{}\" URI=\"#{}\"><ds:Transforms>{}</ds:Transforms>{}\
                 </ds:Reference>",
                self.key_info_reference_id(),
                self.key_info_id(),
                transform(c14n),
                digest_element(self.digest()?, key_info_digest)
            );
        }
        let _ = write!(
            out,
            "<ds:Reference Type=\"{}\" URI=\"#xades-{}\"><ds:Transforms>{}</ds:Transforms>{}\
             </ds:Reference></ds:SignedInfo>",
            uri::SIGNED_PROPERTIES,
            self.id,
            transform(c14n),
            digest_element(self.digest()?, properties_digest)
        );
        Ok(out)
    }

    /// The signature, split around its value.
    fn render(&self, signed_info: &str, properties: &str) -> Result<(String, String), Error> {
        let certificate = Base64::encode_string(&self.signer.certificate.inner().to_der()?);
        let id = &self.id;
        let key_info = if self.signer.options.signs_key_info() {
            format!("<ds:KeyInfo Id=\"{}\">", self.key_info_id())
        } else {
            String::from("<ds:KeyInfo>")
        };
        let declare = |prefix: &str, namespace: &str| {
            if self.splice.binds(prefix, namespace) {
                String::new()
            } else {
                format!(" xmlns:{prefix}=\"{namespace}\"")
            }
        };
        Ok((
            format!(
                "<ds:Signature{ds} Id=\"{id}\">{signed_info}<ds:SignatureValue Id=\"value-{id}\">",
                ds = declare("ds", DSIG),
            ),
            format!(
                "</ds:SignatureValue>{key_info}<ds:X509Data><ds:X509Certificate>{certificate}\
                 </ds:X509Certificate></ds:X509Data></ds:KeyInfo><ds:Object>\
                 <xades:QualifyingProperties{xades} Target=\"#{id}\">{properties}\
                 </xades:QualifyingProperties></ds:Object>{objects}</ds:Signature>",
                xades = declare("xades", uri::XADES),
                objects = self.objects,
            ),
        ))
    }

    /// Puts the signature in its place, then digests the references and the signed properties
    /// and canonicalizes `ds:SignedInfo` where they stand.
    pub(super) fn pending(mut self) -> Result<PendingSignature, Error> {
        let shape = value_shape(&self.signer.certificate, self.signer.algorithm)?;
        let c14n = self.c14n()?;
        let properties = self.signed_properties()?;
        let placeholders = vec![Vec::new(); self.references.len()];
        let (head, tail) = self.render(&self.signed_info(&placeholders, &[], &[])?, &properties)?;
        let document = xml::Document::parse(&self.splice.with(&format!("{head}{tail}")))?;
        if c14n.method != xml::Method::Exclusive {
            if let Some(attribute) = document.inheritable_attribute(written(&document, &self.id)) {
                return Err(Error::InheritedXmlAttribute { attribute });
            }
        }
        let mut digests = Vec::with_capacity(self.references.len());
        for i in 0..self.references.len() {
            if let Some(digest) = &self.references[i].digest {
                digests.push(digest.clone());
                continue;
            }
            let reference = written(&document, &self.reference_id(i));
            let output = document
                .reference_output(reference)
                .expect("rades writes only references it evaluates");
            digests.push(self.digest()?.digest(&output));
            // A countersigned value is not content a content time stamp covers.
            if self.references[i].kind != Some(uri::COUNTERSIGNED) {
                self.references[i].output = Some(output);
            }
        }
        let properties_node = written(&document, &format!("xades-{}", self.id));
        let properties_digest = self
            .digest()?
            .digest(&document.canonicalize(&NodeSet::subtree(properties_node), &c14n));
        let key_info = self.signer.options.signs_key_info().then(|| {
            document.canonicalize(
                &NodeSet::subtree(written(&document, &self.key_info_id())),
                &c14n,
            )
        });
        let digest = self.digest()?;
        let key_info_digest = key_info
            .as_deref()
            .map_or_else(Vec::new, |key_info| digest.digest(key_info));
        let signed_info = self.signed_info(&digests, &properties_digest, &key_info_digest)?;
        let (head, tail) = self.render(&signed_info, &properties)?;
        let document = xml::Document::parse(&self.splice.with(&format!("{head}{tail}")))?;
        let node = document
            .child(written(&document, &self.id), DSIG, "SignedInfo")
            .expect("the signed info was just written");
        let bytes = document.canonicalize(&NodeSet::subtree(node), &c14n);
        let data_to_sign = vec![DataToSign::new(bytes, self.signer.algorithm)];
        Ok(PendingSignature {
            parts: vec![Part {
                draft: self,
                shape,
                key_info,
                head,
                tail,
            }],
            data_to_sign,
        })
    }
}

impl PendingSignature {
    /// The signatures of `pending`, in order, as one operation.
    pub(super) fn all(pending: Vec<Self>) -> Self {
        let (parts, data_to_sign) = pending
            .into_iter()
            .flat_map(|p| p.parts.into_iter().zip(p.data_to_sign))
            .unzip();
        Self {
            parts,
            data_to_sign,
        }
    }

    /// The whole document with each signature in place, `values` in order.
    fn document(&self, values: &[String]) -> Vec<u8> {
        let fragments: Vec<String> = self
            .parts
            .iter()
            .zip(values)
            .map(|(part, value)| format!("{}{value}{}", part.head, part.tail))
            .collect();
        let placed: Vec<(&Splice, &str)> = self
            .parts
            .iter()
            .zip(&fragments)
            .map(|(part, fragment)| (&part.draft.splice, fragment.as_str()))
            .collect();
        Splice::with_all(&placed)
    }

    /// The whole document with the signatures in place and their values empty.
    pub(super) fn unsigned(&self) -> Vec<u8> {
        self.document(&vec![String::new(); self.parts.len()])
    }

    /// The `Id` of the first signature.
    pub(crate) fn id(&self) -> &str {
        &self.parts[0].draft.id
    }

    /// The data to sign, one for each signature value.
    #[must_use]
    pub fn data_to_sign(&self) -> &[DataToSign] {
        &self.data_to_sign
    }

    /// Phase 2: the whole XML with the signature values, matched to the data to sign by position;
    /// an ECDSA value is written as `r ‖ s`.
    ///
    /// # Errors
    /// [`Error::SignatureValueCount`], [`Error::SignatureValueLength`] or
    /// [`Error::InvalidEcdsaSignature`] if the values have the wrong count or shape.
    pub fn complete(self, values: &[SignatureValue]) -> Result<Vec<u8>, Error> {
        if values.len() != self.parts.len() {
            return Err(Error::SignatureValueCount {
                expected: self.parts.len(),
                actual: values.len(),
            });
        }
        let encoded = self
            .parts
            .iter()
            .zip(values)
            .map(|(part, value)| {
                part.shape.check(value)?;
                let raw = match part.shape {
                    ValueShape::Ecdsa { order_len } => ecdsa::to_raw(value.as_bytes(), order_len)?,
                    ValueShape::Rsa { .. } | ValueShape::Ed25519 => value.as_bytes().to_vec(),
                };
                Ok(Base64::encode_string(&raw))
            })
            .collect::<Result<Vec<_>, Error>>()?;
        Ok(self.document(&encoded))
    }
}
