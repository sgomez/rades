//! Augmentation to B-T: a `SignatureTimeStamp` over the canonical `ds:SignatureValue` element
//! (EN 319 132-1, section 5.3).

use base64ct::{Base64, Encoding};
use rand_core::CryptoRng;

use super::signature::derive_id;
use super::{Canonicalization, Document, options, protect};
use crate::cades::SignerPath;
use crate::time_stamp::{TimeStampError, TimeStampRequest, TimeStampToken};
use crate::xml::{self, DSIG, NodeId, NodeSet};
use crate::{DigestAlgorithm, Error, ObjectIdentifier};

/// The signature to stamp, and what its time stamp covers.
struct Target {
    node: NodeId,
    c14n: xml::Canonicalization,
    covered: Vec<u8>,
}

impl Document {
    /// The request to time-stamp the signature at `signature`, a path in the signer tree of
    /// [`Document::signatures`], under `policy` if given.
    ///
    /// It covers the `ds:SignatureValue` element canonicalized with `canonicalization`, which
    /// the time stamp names. [`TimeStampRequest::check`] turns the TSA's response into the token
    /// for [`Document::add_signature_time_stamp`].
    ///
    /// # Errors
    /// Those of [`Document::add_signature_time_stamp`] that do not depend on the token.
    pub fn signature_time_stamp_request(
        &self,
        signature: &SignerPath,
        canonicalization: Canonicalization,
        algorithm: DigestAlgorithm,
        policy: Option<ObjectIdentifier>,
        rng: &mut impl CryptoRng,
    ) -> Result<TimeStampRequest, Error> {
        let target = self.time_stamp_target(signature, canonicalization)?;
        self.stamped(&target, &[])?;
        TimeStampRequest::new(algorithm, &algorithm.digest(&target.covered), policy, rng)
    }

    /// Adds a `SignatureTimeStamp` with `token` to the signature at `signature`, which raises a
    /// B-B signature to B-T, and returns the whole document.
    ///
    /// The signature may come from another program and may already have time stamps. The token
    /// goes last in its `UnsignedSignatureProperties`, which are inserted when missing, as are
    /// its `UnsignedProperties`; nothing else in the document changes. Every reference of every
    /// signature is evaluated before and after and has to cover the same octets.
    ///
    /// # What is not checked
    /// B-T needs a time before the signing certificate expired or was revoked; rades does not
    /// check it, nor anything [`TimeStampRequest::check`] does not.
    ///
    /// # Errors
    /// - [`Error::SignerNotFound`] if the signer tree has no signature at that path.
    /// - [`Error::CanonicalizationWithComments`] if `canonicalization` keeps comments.
    /// - [`Error::NoSignatureValue`] if the signature has no `ds:SignatureValue`, and
    ///   [`Error::NoQualifyingProperties`] if it has no XAdES 1.3.2 `QualifyingProperties`.
    /// - [`Error::InheritedXmlAttribute`] if an ancestor of the `ds:SignatureValue` carries
    ///   `xml:base`, `xml:lang` or `xml:space` and `canonicalization` is not exclusive.
    /// - [`Error::EmptyElement`] if the time stamp would go into an empty-element tag.
    /// - [`Error::ArchiveTimeStamp`] if a signature has an archive time stamp.
    /// - [`Error::EarlierSignatureBroken`] if another signature covers the time stamp, and
    ///   [`Error::EarlierReferenceUnevaluable`] if rades cannot tell whether one does.
    /// - [`TimeStampError::ImprintMismatch`] if the token covers something else.
    pub fn add_signature_time_stamp(
        &self,
        signature: &SignerPath,
        canonicalization: Canonicalization,
        token: &TimeStampToken,
    ) -> Result<Vec<u8>, Error> {
        let target = self.time_stamp_target(signature, canonicalization)?;
        if !token.imprint().covers(&target.covered) {
            return Err(TimeStampError::ImprintMismatch.into());
        }
        self.stamped(&target, &token.to_der()?)
    }

    fn time_stamp_target(
        &self,
        signature: &SignerPath,
        canonicalization: Canonicalization,
    ) -> Result<Target, Error> {
        let node = signature
            .find_in(&self.located, |l| l.countersignatures())?
            .node;
        let c14n = options::created(canonicalization)?;
        let value = self
            .xml
            .child(node, DSIG, "SignatureValue")
            .ok_or(Error::NoSignatureValue)?;
        if c14n.method != xml::Method::Exclusive {
            if let Some(attribute) = self.xml.inheritable_attribute(value) {
                return Err(Error::InheritedXmlAttribute { attribute });
            }
        }
        Ok(Target {
            node,
            covered: self.xml.canonicalize(&NodeSet::subtree(value), &c14n),
            c14n,
        })
    }

    /// The document with a `SignatureTimeStamp` holding `token` in the target's properties.
    fn stamped(&self, target: &Target, token: &[u8]) -> Result<Vec<u8>, Error> {
        let xml = &self.xml;
        let place = self.unsigned_signature_property(target.node)?;
        let id = self.time_stamp_id(target, token);
        let stamp = format!(
            "<xades:SignatureTimeStamp{} Id=\"signature-time-stamp-{id}\">\
             <ds:CanonicalizationMethod Algorithm=\"{}\"></ds:CanonicalizationMethod>\
             <xades:EncapsulatedTimeStamp Id=\"signature-time-stamp-token-{id}\">{}\
             </xades:EncapsulatedTimeStamp></xades:SignatureTimeStamp>",
            place.declare,
            target.c14n.uri(),
            Base64::encode_string(token),
        );
        let bytes = place.wrapped("", "").with(&stamp);
        let after = xml::Document::parse(&bytes)?;
        let external = self.external_references(target.node);
        protect::check(
            xml,
            &after,
            &[&format!("signature-time-stamp-{id}")],
            &external,
        )?;
        Ok(bytes)
    }

    /// What `signature` references outside, which cannot be this document, which holds its value.
    pub(super) fn external_references(&self, signature: NodeId) -> Vec<&str> {
        let xml = &self.xml;
        xml.child(signature, DSIG, "SignedInfo")
            .into_iter()
            .flat_map(|info| xml.children_named(info, DSIG, "Reference"))
            .filter_map(|reference| xml.attribute(reference, "URI"))
            .filter(|uri| !uri.is_empty() && !uri.starts_with('#'))
            .collect()
    }

    /// An `Id` stem derived from the inputs that no element of the document has.
    fn time_stamp_id(&self, target: &Target, token: &[u8]) -> String {
        let identifiers = self.xml.identifiers();
        let in_use = |id: &str| {
            identifiers.contains_key(format!("signature-time-stamp-{id}").as_str())
                || identifiers.contains_key(format!("signature-time-stamp-token-{id}").as_str())
        };
        (0..=u64::MAX)
            .map(|attempt| {
                derive_id(&[
                    b"signature-time-stamp",
                    self.xml.bytes(),
                    &target.node.index().to_be_bytes(),
                    target.c14n.uri().as_bytes(),
                    token,
                    &attempt.to_be_bytes(),
                ])
            })
            .find(|id| !in_use(id))
            .expect("a derived identifier is free")
    }
}
