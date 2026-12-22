//! The XMLDSig layer of a signature: `SignedInfo`, its references and their transforms.

use super::{DSIG, base64};
use crate::xml::{self, NodeId};
use crate::{DigestAlgorithm, SignatureAlgorithm};

const EXCLUSIVE: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
const FILTER2: &str = "http://www.w3.org/2002/06/xmldsig-filter2";
const XPATH: &str = "http://www.w3.org/TR/1999/REC-xpath-19991116";
const BASE64: &str = "http://www.w3.org/2000/09/xmldsig#base64";
const ENVELOPED_SIGNATURE: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";

/// One of the six canonicalizations of XML that XMLDSig names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Canonicalization {
    /// Canonical XML 1.0.
    Inclusive10,
    /// Canonical XML 1.0 with comments.
    Inclusive10WithComments,
    /// Canonical XML 1.1.
    Inclusive11,
    /// Canonical XML 1.1 with comments.
    Inclusive11WithComments,
    /// Exclusive XML Canonicalization 1.0.
    Exclusive,
    /// Exclusive XML Canonicalization 1.0 with comments.
    ExclusiveWithComments,
}

impl Canonicalization {
    const ALL: [Self; 6] = [
        Self::Inclusive10,
        Self::Inclusive10WithComments,
        Self::Inclusive11,
        Self::Inclusive11WithComments,
        Self::Exclusive,
        Self::ExclusiveWithComments,
    ];

    /// The algorithm URI.
    #[must_use]
    pub fn uri(self) -> &'static str {
        match self {
            Self::Inclusive10 => "http://www.w3.org/TR/2001/REC-xml-c14n-20010315",
            Self::Inclusive10WithComments => {
                "http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments"
            }
            Self::Inclusive11 => "http://www.w3.org/2006/12/xml-c14n11",
            Self::Inclusive11WithComments => "http://www.w3.org/2006/12/xml-c14n11#WithComments",
            Self::Exclusive => EXCLUSIVE,
            Self::ExclusiveWithComments => "http://www.w3.org/2001/10/xml-exc-c14n#WithComments",
        }
    }

    /// The canonicalization `uri` names, if it is one of the six.
    #[must_use]
    pub fn from_uri(uri: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.uri() == uri)
    }
}

/// A step of a reference's transforms, as written; reading runs none of them.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Transform {
    /// A canonicalization.
    Canonicalization {
        /// Which one.
        method: Canonicalization,
        /// The `InclusiveNamespaces` prefix list of an exclusive canonicalization.
        inclusive_prefixes: Vec<String>,
    },
    /// Base64 decoding.
    Base64,
    /// Leaves out the signature that holds the reference.
    EnvelopedSignature,
    /// An XPath 1.0 filter, with its expression.
    XPath(String),
    /// An XPath Filter 2.0, with its steps in order.
    XPathFilter2(Vec<XPathFilter>),
    /// A transform rades does not know.
    Other {
        /// The algorithm URI.
        algorithm: String,
        /// The `ds:Transform` element as written.
        xml: String,
    },
}

/// A step of an XPath Filter 2.0 transform.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XPathFilter {
    /// `intersect`, `subtract` or `union`, as written.
    pub filter: String,
    /// The XPath expression.
    pub expression: String,
}

/// A `ds:Reference` of a signature, as written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reference {
    id: Option<String>,
    uri: Option<String>,
    kind: Option<String>,
    transforms: Vec<Transform>,
    digest_method: String,
    digest_value: Option<Vec<u8>>,
}

impl Reference {
    /// The `Id` attribute.
    #[must_use]
    pub fn id(&self) -> Option<&str> {
        self.id.as_deref()
    }

    /// The `URI` attribute: `None` when absent, `""` for the whole document.
    #[must_use]
    pub fn uri(&self) -> Option<&str> {
        self.uri.as_deref()
    }

    /// The `Type` attribute.
    #[must_use]
    pub fn reference_type(&self) -> Option<&str> {
        self.kind.as_deref()
    }

    /// The transforms, in order.
    #[must_use]
    pub fn transforms(&self) -> &[Transform] {
        &self.transforms
    }

    /// The `DigestMethod` algorithm URI.
    #[must_use]
    pub fn digest_method(&self) -> &str {
        &self.digest_method
    }

    /// The digest algorithm, when rades knows the URI.
    #[must_use]
    pub fn digest_algorithm(&self) -> Option<DigestAlgorithm> {
        digest_algorithm(&self.digest_method)
    }

    /// The `DigestValue`, unverified; `None` when it is not Base64.
    #[must_use]
    pub fn digest_value(&self) -> Option<&[u8]> {
        self.digest_value.as_deref()
    }
}

/// The digest algorithm a `DigestMethod` URI names, SHA-1 aside.
pub(super) fn digest_algorithm(uri: &str) -> Option<DigestAlgorithm> {
    Some(match uri {
        "http://www.w3.org/2001/04/xmlenc#sha256" => DigestAlgorithm::Sha256,
        "http://www.w3.org/2001/04/xmldsig-more#sha384" => DigestAlgorithm::Sha384,
        "http://www.w3.org/2001/04/xmlenc#sha512" => DigestAlgorithm::Sha512,
        "http://www.w3.org/2007/05/xmldsig-more#sha3-256" => DigestAlgorithm::Sha3_256,
        "http://www.w3.org/2007/05/xmldsig-more#sha3-384" => DigestAlgorithm::Sha3_384,
        "http://www.w3.org/2007/05/xmldsig-more#sha3-512" => DigestAlgorithm::Sha3_512,
        _ => return None,
    })
}

/// The signature algorithm a `SignatureMethod` URI names (RFC 9231).
pub(super) fn signature_algorithm(uri: &str) -> Option<SignatureAlgorithm> {
    let name = [
        "http://www.w3.org/2001/04/xmldsig-more#",
        "http://www.w3.org/2007/05/xmldsig-more#",
        "http://www.w3.org/2021/04/xmldsig-more#",
    ]
    .iter()
    .find_map(|prefix| uri.strip_prefix(prefix))?;
    let digest = |name: &str| match name {
        "sha256" => Some(DigestAlgorithm::Sha256),
        "sha384" => Some(DigestAlgorithm::Sha384),
        "sha512" => Some(DigestAlgorithm::Sha512),
        "sha3-256" => Some(DigestAlgorithm::Sha3_256),
        "sha3-384" => Some(DigestAlgorithm::Sha3_384),
        "sha3-512" => Some(DigestAlgorithm::Sha3_512),
        _ => None,
    };
    if let Some(name) = name.strip_suffix("-rsa-MGF1") {
        digest(name).map(SignatureAlgorithm::RsaPss)
    } else if let Some(name) = name.strip_prefix("ecdsa-") {
        digest(name).map(SignatureAlgorithm::Ecdsa)
    } else {
        // RSA PKCS#1 v1.5 with SHA-3 has no URI.
        name.strip_prefix("rsa-")
            .filter(|name| !name.starts_with("sha3"))
            .and_then(digest)
            .map(SignatureAlgorithm::RsaPkcs1v15)
    }
}

pub(in crate::xades) fn reference(xml: &xml::Document, node: NodeId) -> Reference {
    let transforms = xml
        .child(node, DSIG, "Transforms")
        .map(|list| {
            xml.children_named(list, DSIG, "Transform")
                .map(|t| transform(xml, t))
                .collect()
        })
        .unwrap_or_default();
    Reference {
        id: xml.attribute(node, "Id").map(str::to_owned),
        uri: xml.attribute(node, "URI").map(str::to_owned),
        kind: xml.attribute(node, "Type").map(str::to_owned),
        transforms,
        digest_method: algorithm(xml, xml.child(node, DSIG, "DigestMethod")),
        digest_value: xml
            .child(node, DSIG, "DigestValue")
            .and_then(|value| base64(&xml.text_content(value))),
    }
}

/// The `Algorithm` attribute of `node`, `""` when missing.
pub(super) fn algorithm(xml: &xml::Document, node: Option<NodeId>) -> String {
    node.and_then(|node| xml.attribute(node, "Algorithm"))
        .unwrap_or_default()
        .to_owned()
}

fn transform(xml: &xml::Document, node: NodeId) -> Transform {
    let uri = algorithm(xml, Some(node));
    if let Some(method) = Canonicalization::from_uri(&uri) {
        let inclusive_prefixes = xml
            .child(node, EXCLUSIVE, "InclusiveNamespaces")
            .and_then(|list| xml.attribute(list, "PrefixList"))
            .map(|list| list.split_whitespace().map(str::to_owned).collect())
            .unwrap_or_default();
        return Transform::Canonicalization {
            method,
            inclusive_prefixes,
        };
    }
    match uri.as_str() {
        BASE64 => Transform::Base64,
        ENVELOPED_SIGNATURE => Transform::EnvelopedSignature,
        XPATH => match xml.child(node, DSIG, "XPath") {
            Some(path) => Transform::XPath(xml.text_content(path)),
            None => other(xml, node, uri),
        },
        FILTER2 => Transform::XPathFilter2(
            xml.children_named(node, FILTER2, "XPath")
                .map(|step| XPathFilter {
                    filter: xml.attribute(step, "Filter").unwrap_or_default().to_owned(),
                    expression: xml.text_content(step),
                })
                .collect(),
        ),
        _ => other(xml, node, uri),
    }
}

fn other(xml: &xml::Document, node: NodeId, algorithm: String) -> Transform {
    Transform::Other {
        algorithm,
        xml: xml.source(node).to_owned(),
    }
}
