//! Adding the policy document to a finished signature (EN 319 122-1, section 5.2.10).

use der::Encode;

use super::decode::decode_to_extend;
use super::rewrite::Rewrite;
use super::{SignerPath, raw_attribute};
use crate::signature_policy::ID_SIGNATURE_POLICY_STORE;
use crate::{Error, SignaturePolicy, SignaturePolicyStore};

/// Adds the `signature-policy-store` unsigned attribute to `signer`, a path in the signer tree
/// [`decode`](super::decode()) returns for `signature`.
///
/// The signature may come from another program and be in BER. Any bytes after it are dropped. The
/// result is DER, so its signers may come in another order: decode it again before naming another.
/// What was signed, the certificates and the unsigned attributes already there do not change,
/// except that a countersignature given a policy store carries the new one.
///
/// # What is not checked
/// An embedded document must have the digest the signer's policy carries, but rades cannot tell
/// and adds it unchecked when:
/// - the policy hash is SHA-1, which rades only computes to validate, as in
///   [`ExplicitPolicy::age_v1_9`](crate::ExplicitPolicy::age_v1_9);
/// - the document is a machine-readable policy, ASN.1 (a single `SEQUENCE`) or XML in an ETSI
///   policy namespace, whose specification hashes a part of it rather than its bytes.
///
/// Nor is the document behind a local URI checked.
///
/// # Errors
/// - Those of [`decode`](super::decode()), and [`Error::RejectedDigestAlgorithm`] if a signer uses
///   MD5.
/// - [`Error::ArchiveTimeStamp`] if it has an archive time stamp.
/// - [`Error::SignerNotFound`] if the tree has no signer at that path.
/// - [`Error::UnknownPolicyHash`] if the signer has no explicit policy or its hash is a zero
///   hash.
/// - [`Error::SignaturePolicyStorePresent`] if the signer already has a policy store.
/// - [`Error::PolicyDocumentMismatch`] if the document is not the one the policy hash covers.
/// - [`Error::Encoding`] if a URI is not ASCII.
pub fn add_signature_policy_store(
    signature: &[u8],
    signer: &SignerPath,
    store: &SignaturePolicyStore,
) -> Result<Vec<u8>, Error> {
    let decoded = decode_to_extend(signature)?;
    let mut rewrite = Rewrite::open(signature)?;
    let target = signer.find(decoded.signers())?;
    let policy = match target.signature_policy() {
        Some(SignaturePolicy::Explicit(policy)) if !policy.has_zero_hash() => policy,
        _ => return Err(Error::UnknownPolicyHash),
    };
    // A malformed store counts too.
    let mut unsigned = target.unsigned_attributes().iter();
    if unsigned.any(|a| a.oid() == ID_SIGNATURE_POLICY_STORE) {
        return Err(Error::SignaturePolicyStorePresent);
    }
    if !store.fits(policy) {
        return Err(Error::PolicyDocumentMismatch);
    }
    let attribute = raw_attribute(ID_SIGNATURE_POLICY_STORE, &store.to_der()?)?.to_der()?;
    rewrite.add_unsigned_attributes(&[(signer, attribute)])?;
    rewrite.finish()
}
