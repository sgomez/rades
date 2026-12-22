//! The qualifying properties of a signature: every one raw, those of XAdES 1.3.2 decoded.

mod decode;

use super::time_stamp::TimeStampProperty;
use super::{DSIG, Generation, base64, dsig};
use crate::xml::{self, NodeId};
use crate::{
    Certificate, CommitmentTypeIndication, SignaturePolicy, SignaturePolicyStore,
    SignerAttributesV2, SignerLocation, SigningTime,
};

/// A signed or unsigned property as written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Property {
    namespace: Option<String>,
    name: String,
    signed: bool,
    xml: String,
}

impl Property {
    /// The namespace of the element.
    #[must_use]
    pub fn namespace(&self) -> Option<&str> {
        self.namespace.as_deref()
    }

    /// The local name of the element, such as `SigningTime`.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Whether it is inside `SignedProperties`.
    #[must_use]
    pub fn is_signed(&self) -> bool {
        self.signed
    }

    /// The element as written, without the namespace declarations of its ancestors.
    #[must_use]
    pub fn xml(&self) -> &str {
        &self.xml
    }
}

/// The `SigningCertificateV2` or v1 `SigningCertificate` property.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SigningCertificate {
    /// `SigningCertificate`, which EN 319 132-1 forbids in a new signature.
    V1(Vec<CertificateReference>),
    /// `SigningCertificateV2`.
    V2(Vec<CertificateReference>),
}

impl SigningCertificate {
    /// The `Cert` elements, in order.
    #[must_use]
    pub fn certificates(&self) -> &[CertificateReference] {
        match self {
            Self::V1(certificates) | Self::V2(certificates) => certificates,
        }
    }
}

/// A `Cert` of the signing certificate property: a digest of a certificate and its issuer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateReference {
    digest_method: String,
    digest: Option<Vec<u8>>,
    issuer_serial: Option<IssuerSerial>,
}

impl CertificateReference {
    /// The `DigestMethod` algorithm URI of `CertDigest`.
    #[must_use]
    pub fn digest_method(&self) -> &str {
        &self.digest_method
    }

    /// The `DigestValue` of `CertDigest`; `None` when it is not Base64.
    #[must_use]
    pub fn digest(&self) -> Option<&[u8]> {
        self.digest.as_deref()
    }

    /// The issuer and serial number of the certificate.
    #[must_use]
    pub fn issuer_serial(&self) -> Option<&IssuerSerial> {
        self.issuer_serial.as_ref()
    }
}

/// The issuer and serial number of a certificate, as each version writes them.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum IssuerSerial {
    /// v1 `IssuerSerial`: the issuer name and the decimal serial number, as text.
    Text {
        /// `X509IssuerName`.
        issuer: String,
        /// `X509SerialNumber`.
        serial: String,
    },
    /// `IssuerSerialV2`: a DER `IssuerSerial` (RFC 5035); `None` when it is not Base64.
    Der(Option<Vec<u8>>),
}

/// The signed data objects a commitment type applies to.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CommitmentScope {
    /// `AllSignedDataObjects`.
    AllSignedObjects,
    /// The `ObjectReference`s, as written and in document order.
    Objects(Vec<String>),
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Properties {
    pub(super) raw: Vec<Property>,
    pub(super) signing_time: Option<SigningTime>,
    pub(super) signing_certificate: Option<SigningCertificate>,
    /// How many signing certificate properties are signed.
    pub(super) signing_certificates: usize,
    /// The certificates of the unsigned `CertificateValues`.
    pub(super) certificate_values: Vec<Certificate>,
    pub(super) content_time_stamps: Vec<TimeStampProperty>,
    pub(super) signature_time_stamps: Vec<TimeStampProperty>,
    pub(super) signature_policy: Option<SignaturePolicy>,
    pub(super) signature_policy_store: Option<SignaturePolicyStore>,
    pub(super) commitment_types: Vec<CommitmentTypeIndication>,
    pub(super) commitment_scopes: Vec<CommitmentScope>,
    pub(super) signer_location: Option<SignerLocation>,
    pub(super) signer_attributes: Option<SignerAttributesV2>,
    pub(super) certified_roles: Vec<String>,
    pub(super) signed_assertions: Vec<String>,
}

const CONTAINERS: [(&str, &str, bool); 4] = [
    ("SignedProperties", "SignedSignatureProperties", true),
    ("SignedProperties", "SignedDataObjectProperties", true),
    ("UnsignedProperties", "UnsignedSignatureProperties", false),
    ("UnsignedProperties", "UnsignedDataObjectProperties", false),
];

impl Properties {
    pub(super) fn read(xml: &xml::Document, qualifying: NodeId, generation: Generation) -> Self {
        let namespace = xml
            .element(qualifying)
            .and_then(|e| e.namespace.as_deref())
            .unwrap_or_default();
        let mut properties = Self::default();
        for (outer, inner, signed) in CONTAINERS {
            for node in xml
                .children_named(qualifying, namespace, outer)
                .flat_map(|outer| xml.children_named(outer, namespace, inner))
                .flat_map(|inner| xml.child_elements(inner))
            {
                let element = xml.element(node).expect("an element");
                properties.raw.push(Property {
                    namespace: element.namespace.clone(),
                    name: element.local.clone(),
                    signed,
                    xml: xml.source(node).to_owned(),
                });
                if signed
                    && (generation == Generation::Xades132
                        || ["SigningTime", "SigningCertificate"].contains(&element.local.as_str()))
                    && xml.is(node, namespace, &element.local)
                {
                    properties.decode(xml, node, &element.local);
                }
                if generation == Generation::Xades132 {
                    let time_stamps = if signed {
                        &mut properties.content_time_stamps
                    } else {
                        &mut properties.signature_time_stamps
                    };
                    time_stamps.extend(TimeStampProperty::read(xml, node, signed));
                }
                if !signed && xml.is(node, namespace, "CertificateValues") {
                    properties
                        .certificate_values
                        .extend(decode::certificate_values(xml, node, namespace));
                }
                if !signed
                    && generation == Generation::Xades132
                    && xml.is(node, super::XADES_141, "SignaturePolicyStore")
                {
                    properties.signature_policy_store = decode::policy_store(xml, node);
                }
            }
        }
        properties
    }
}

/// The `Cert`s of the property `node`. Before XAdES 1.3.2 the digest elements may be XAdES's own.
fn certificate_references(
    xml: &xml::Document,
    node: NodeId,
    v2: bool,
) -> Vec<CertificateReference> {
    let ns = xml
        .element(node)
        .and_then(|e| e.namespace.as_deref())
        .unwrap_or_default();
    let digest_child = |parent, name| {
        xml.child(parent, DSIG, name).or_else(|| {
            let own = ns != super::XADES_132;
            own.then(|| xml.child(parent, ns, name)).flatten()
        })
    };
    xml.children_named(node, ns, "Cert")
        .map(|cert| {
            let digest = xml.child(cert, ns, "CertDigest");
            let issuer_serial = if v2 {
                xml.child(cert, ns, "IssuerSerialV2")
                    .map(|value| IssuerSerial::Der(base64(&xml.text_content(value))))
            } else {
                xml.child(cert, ns, "IssuerSerial")
                    .map(|pair| IssuerSerial::Text {
                        issuer: text(xml, xml.child(pair, DSIG, "X509IssuerName")),
                        serial: text(xml, xml.child(pair, DSIG, "X509SerialNumber"))
                            .trim()
                            .to_owned(),
                    })
            };
            CertificateReference {
                digest_method: dsig::algorithm(
                    xml,
                    digest.and_then(|d| digest_child(d, "DigestMethod")),
                ),
                digest: digest
                    .and_then(|d| digest_child(d, "DigestValue"))
                    .and_then(|value| base64(&xml.text_content(value))),
                issuer_serial,
            }
        })
        .collect()
}

fn text(xml: &xml::Document, node: Option<NodeId>) -> String {
    node.map(|node| xml.text_content(node)).unwrap_or_default()
}
