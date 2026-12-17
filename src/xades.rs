//! XAdES baseline signatures B-B and B-T (EN 319 132-1), in two phases (ADR-0002, ADR-0004).
#![allow(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::format_push_string,
    clippy::format_collect,
    clippy::doc_markdown
)]

mod document;
mod draft;
mod error;
mod existing;
mod properties;
#[cfg(test)]
mod tests;
mod write;

pub use document::{Document, SignatureInfo};
pub use draft::PendingSignature;
pub use error::XadesError;

use crate::xml;
use crate::{
    Certificate, CommitmentType, Error, ExplicitPolicy, SignatureAlgorithm, SignerAttributesV2,
    SignerLocation, SigningTime,
};

/// A canonicalization method of XML Signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum Canonicalization {
    /// C14N 1.0.
    Inclusive10,
    /// C14N 1.0 with comments.
    Inclusive10WithComments,
    /// C14N 1.1.
    #[default]
    Inclusive11,
    /// C14N 1.1 with comments.
    Inclusive11WithComments,
    /// Exclusive C14N 1.0.
    Exclusive,
    /// Exclusive C14N 1.0 with comments.
    ExclusiveWithComments,
}

impl Canonicalization {
    pub(crate) fn engine(self) -> xml::Canonicalization {
        use xml::Method;
        let (method, comments) = match self {
            Self::Inclusive10 => (Method::Inclusive10, false),
            Self::Inclusive10WithComments => (Method::Inclusive10, true),
            Self::Inclusive11 => (Method::Inclusive11, false),
            Self::Inclusive11WithComments => (Method::Inclusive11, true),
            Self::Exclusive => (Method::Exclusive, false),
            Self::ExclusiveWithComments => (Method::Exclusive, true),
        };
        xml::Canonicalization::new(method, comments)
    }

    /// The method's URI.
    #[must_use]
    pub fn uri(self) -> &'static str {
        self.engine().uri()
    }
}

/// How an enveloped signature names what it signs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Enveloped<'a> {
    /// The whole document through `enveloped-signature`: no later signature can go in it.
    Alone,
    /// The whole document minus every `ds:Signature` (XPath Filter 2.0), open to co-signatures.
    Open,
    /// Only the element with this identifier: an internally detached signature.
    Element(&'a str),
}

/// The content of an enveloping signature.
#[derive(Debug, Clone, Copy)]
pub enum Enveloping<'a> {
    /// Any bytes, written in base64.
    Binary {
        /// The content.
        bytes: &'a [u8],
        /// Its MIME type.
        mime_type: &'a str,
    },
    /// An XML document, whose root element goes in the signature.
    Xml(&'a [u8]),
}

/// A document a detached signature references.
#[derive(Debug, Clone, Copy)]
pub struct DetachedDocument<'a> {
    /// The `URI` of its reference.
    pub uri: &'a str,
    /// Its MIME type.
    pub mime_type: &'a str,
    /// What rades digests.
    pub content: DetachedContent<'a>,
}

/// The content of a detached document.
#[derive(Debug, Clone, Copy)]
pub enum DetachedContent<'a> {
    /// Its bytes.
    Bytes(&'a [u8]),
    /// Its digest, with the digest algorithm of the signature algorithm.
    Digest(&'a [u8]),
}

/// XAdES options beyond the signature algorithm and time.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct Options {
    canonicalization: Canonicalization,
    chain: Vec<Certificate>,
    sign_key_info: bool,
    policy: Option<ExplicitPolicy>,
    policy_uri: Option<String>,
    commitment: Option<CommitmentType>,
    signer_attributes: Option<SignerAttributesV2>,
    location: Option<SignerLocation>,
    parent: Option<String>,
    v1_properties: bool,
}

impl Options {
    /// Canonicalization of `ds:SignedInfo` and of the content references; C14N 1.1 by default.
    #[must_use]
    pub fn canonicalization(mut self, c14n: Canonicalization) -> Self {
        self.canonicalization = c14n;
        self
    }

    /// Certificates `ds:KeyInfo` carries after the signer's, typically its chain.
    #[must_use]
    pub fn chain(mut self, chain: Vec<Certificate>) -> Self {
        self.chain = chain;
        self
    }

    /// A reference covers `ds:KeyInfo`.
    #[must_use]
    pub fn sign_key_info(mut self) -> Self {
        self.sign_key_info = true;
        self
    }

    /// `SignaturePolicyIdentifier`.
    #[must_use]
    pub fn signature_policy(mut self, policy: ExplicitPolicy) -> Self {
        self.policy = Some(policy);
        self
    }

    /// Names the policy by this URI instead of its OID, as FacturaE does.
    #[must_use]
    pub fn policy_uri(mut self, uri: impl Into<String>) -> Self {
        self.policy_uri = Some(uri.into());
        self
    }

    /// `CommitmentTypeIndication` over all the signed data objects.
    #[must_use]
    pub fn commitment_type(mut self, commitment: CommitmentType) -> Self {
        self.commitment = Some(commitment);
        self
    }

    /// `SignerRoleV2` with claimed roles.
    #[must_use]
    pub fn signer_attributes(mut self, attributes: SignerAttributesV2) -> Self {
        self.signer_attributes = Some(attributes);
        self
    }

    /// `SignatureProductionPlaceV2`.
    #[must_use]
    pub fn signer_location(mut self, location: SignerLocation) -> Self {
        self.location = Some(location);
        self
    }

    /// `SigningCertificate`, `SignerRole` and `SignatureProductionPlace` (v1) instead of their V2
    /// forms, only for the `VALIDe` trial.
    #[must_use]
    pub fn v1_properties(mut self) -> Self {
        self.v1_properties = true;
        self
    }

    /// The element, named by identifier, an enveloped signature goes in; the root by default.
    #[must_use]
    pub fn parent(mut self, id: impl Into<String>) -> Self {
        self.parent = Some(id.into());
        self
    }
}

/// Who signs, how and when.
#[derive(Debug, Clone, Copy)]
pub struct Signer<'a> {
    /// The signer's certificate.
    pub certificate: &'a Certificate,
    /// The signature algorithm, which must fit the certificate's key.
    pub algorithm: SignatureAlgorithm,
    /// The signing time.
    pub time: SigningTime,
}

/// Phase 1 of an enveloping signature.
pub fn sign_enveloping(
    content: Enveloping<'_>,
    signer: Signer<'_>,
    options: &Options,
) -> Result<PendingSignature, Error> {
    draft::enveloping(content, signer, options)
}

/// Phase 1 of a detached signature over one or several documents.
pub fn sign_detached(
    documents: &[DetachedDocument<'_>],
    signer: Signer<'_>,
    options: &Options,
) -> Result<PendingSignature, Error> {
    draft::detached(documents, signer, options)
}
