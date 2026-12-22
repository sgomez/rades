//! Adding the policy document to a finished signature: a `SignaturePolicyStore` (TS 119 132-1,
//! section 5.5.1; TS 119 134-2, `XAdES/BB/16` and `/17`).

use base64ct::{Base64, Encoding};

use super::read::XADES_141;
use super::signature::{derive_id, escape};
use super::{Document, protect};
use crate::cades::SignerPath;
use crate::xml;
use crate::{DocSpecification, Error, PolicyDocument, SignaturePolicy, SignaturePolicyStore};

impl Document {
    /// Adds `store` to the signature at `signature`, a path in the signer tree of
    /// [`Document::signatures`], and returns the whole document.
    ///
    /// The signature may come from another program. The store goes last in its
    /// `UnsignedSignatureProperties`, which are inserted when missing, as are its
    /// `UnsignedProperties`, in the XAdES 1.4.1 namespace; nothing else in the document changes.
    /// Every reference of every signature is evaluated before and after and has to cover the same
    /// octets.
    ///
    /// # What is not checked
    /// An embedded document must have the digest the signature's policy carries, but rades cannot
    /// tell and adds it unchecked when:
    /// - the policy hash is SHA-1, which rades only computes to validate;
    /// - the document is a machine-readable policy, ASN.1 (a single `SEQUENCE`) or XML in an ETSI
    ///   policy namespace, whose specification hashes a part of it rather than its bytes.
    ///
    /// Nor is the document behind a local URI checked.
    ///
    /// # Errors
    /// - [`Error::SignerNotFound`] if the signer tree has no signature at that path.
    /// - [`Error::UnknownPolicyHash`] if the signature has no explicit policy or its hash is a
    ///   zero hash.
    /// - [`Error::SignaturePolicyStorePresent`] if the signature already has a policy store.
    /// - [`Error::PolicyDocumentMismatch`] if the document is not the one the policy hash covers.
    /// - [`Error::NoQualifyingProperties`] if the signature has no XAdES 1.3.2
    ///   `QualifyingProperties`, and [`Error::EmptyElement`] if the store would go into an
    ///   empty-element tag.
    /// - [`Error::ArchiveTimeStamp`] if a signature has an archive time stamp.
    /// - [`Error::EarlierSignatureBroken`] if another signature covers the store, and
    ///   [`Error::EarlierReferenceUnevaluable`] if rades cannot tell whether one does.
    pub fn add_signature_policy_store(
        &self,
        signature: &SignerPath,
        store: &SignaturePolicyStore,
    ) -> Result<Vec<u8>, Error> {
        let node = signature
            .find_in(&self.located, |l| l.countersignatures())?
            .node;
        let target = signature.find_in(&self.signatures, |s| s.countersignatures())?;
        let policy = match target.signature_policy() {
            Some(SignaturePolicy::Explicit(policy)) if !policy.has_zero_hash() => policy,
            _ => return Err(Error::UnknownPolicyHash),
        };
        if target
            .properties()
            .iter()
            .any(|p| !p.is_signed() && p.name() == "SignaturePolicyStore")
        {
            return Err(Error::SignaturePolicyStorePresent);
        }
        if !store.fits(policy) {
            return Err(Error::PolicyDocumentMismatch);
        }
        let place = self.unsigned_signature_property(node)?;
        let id = self.policy_store_id(node, store);
        let specification = match store.specification() {
            DocSpecification::Oid(oid) => format!("urn:oid:{oid}"),
            DocSpecification::Uri(uri) => escape(uri, false),
        };
        let document = match store.document() {
            PolicyDocument::Encoded(document) => format!(
                "<xades141:SignaturePolicyDocument>{}</xades141:SignaturePolicyDocument>",
                Base64::encode_string(document)
            ),
            PolicyDocument::LocalUri(local) => format!(
                "<xades141:SigPolDocLocalURI>{}</xades141:SigPolDocLocalURI>",
                escape(local, false)
            ),
        };
        let element = format!(
            "<xades141:SignaturePolicyStore xmlns:xades141=\"{XADES_141}\"{} \
             Id=\"signature-policy-store-{id}\"><xades141:SPDocSpecification>\
             <xades:Identifier>{specification}</xades:Identifier>\
             </xades141:SPDocSpecification>{document}</xades141:SignaturePolicyStore>",
            place.declare,
        );
        let bytes = place.wrapped("", "").with(&element);
        let after = xml::Document::parse(&bytes)?;
        protect::check(
            &self.xml,
            &after,
            &[&format!("signature-policy-store-{id}")],
            &self.external_references(node),
        )?;
        Ok(bytes)
    }

    /// An `Id` stem derived from the inputs that no element of the document has.
    fn policy_store_id(&self, node: xml::NodeId, store: &SignaturePolicyStore) -> String {
        let identifiers = self.xml.identifiers();
        let document: Vec<u8> = match store.document() {
            PolicyDocument::Encoded(document) => document.clone(),
            PolicyDocument::LocalUri(local) => local.as_bytes().to_vec(),
        };
        let specification = match store.specification() {
            DocSpecification::Oid(oid) => oid.to_string(),
            DocSpecification::Uri(uri) => uri.clone(),
        };
        (0..=u64::MAX)
            .map(|attempt| {
                derive_id(&[
                    b"signature-policy-store",
                    self.xml.bytes(),
                    &node.index().to_be_bytes(),
                    specification.as_bytes(),
                    &document,
                    &attempt.to_be_bytes(),
                ])
            })
            .find(|id| !identifiers.contains_key(format!("signature-policy-store-{id}").as_str()))
            .expect("a derived identifier is free")
    }
}
