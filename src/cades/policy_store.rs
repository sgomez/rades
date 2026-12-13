//! Adding the policy document to a finished signature (EN 319 122-1, section 5.2.10).

use der::Encode;

use super::rewrite::Rewrite;
use super::{decode, raw_attribute};
use crate::signature_policy::ID_SIGNATURE_POLICY_STORE;
use crate::{Error, SignaturePolicy, SignaturePolicyStore};

/// Adds the `signature-policy-store` unsigned attribute to the signer at position `signer` of
/// [`DecodedSignature::signers`](super::DecodedSignature::signers).
///
/// The signature may come from another program and be in BER. The result is DER, so its signers
/// may come in another order. What was signed and the certificates do not change, and the
/// unsigned attributes already there keep the encoding received, even if it is BER.
///
/// # What is not checked
/// An embedded document must have the digest the signer's policy carries, but rades cannot tell
/// and adds it unchecked when:
/// - the policy hash is SHA-1, which rades does not compute, as in
///   [`ExplicitPolicy::age_v1_9`](crate::ExplicitPolicy::age_v1_9);
/// - the document is a machine-readable policy, ASN.1 (a single `SEQUENCE`) or XML in an ETSI
///   policy namespace, whose specification hashes a part of it rather than its bytes.
///
/// Nor is the document behind a local URI checked.
///
/// # Errors
/// - [`Error::MalformedSignature`] or [`Error::RejectedDigestAlgorithm`] if the signature does
///   not [decode](super::decode()).
/// - [`Error::ArchiveTimeStamp`] if it has an archive time stamp.
/// - [`Error::SignerNotFound`] if it has no signer at that position.
/// - [`Error::UnknownPolicyHash`] if the signer has no explicit policy or its hash is a zero
///   hash.
/// - [`Error::SignaturePolicyStorePresent`] if the signer already has a policy store.
/// - [`Error::PolicyDocumentMismatch`] if the document is not the one the policy hash covers.
/// - [`Error::Encoding`] if a URI is not ASCII.
pub fn add_signature_policy_store(
    signature: &[u8],
    signer: usize,
    store: &SignaturePolicyStore,
) -> Result<Vec<u8>, Error> {
    let decoded = decode(signature)?;
    let mut rewrite = Rewrite::open(signature)?;
    let signers = decoded.signers();
    let target = signers.get(signer).ok_or(Error::SignerNotFound {
        signer,
        signers: signers.len(),
    })?;
    let policy = match target.signature_policy() {
        Some(SignaturePolicy::Explicit(policy)) if !policy.has_zero_hash() => policy,
        _ => return Err(Error::UnknownPolicyHash),
    };
    if target.signature_policy_store().is_some() {
        return Err(Error::SignaturePolicyStorePresent);
    }
    if !store.fits(policy) {
        return Err(Error::PolicyDocumentMismatch);
    }
    let attribute = raw_attribute(ID_SIGNATURE_POLICY_STORE, &store.to_der()?)?;
    rewrite.add_unsigned_attribute(signer, attribute.to_der()?);
    rewrite.finish()
}
