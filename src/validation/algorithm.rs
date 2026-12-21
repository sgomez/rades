//! Reading the scheme and parameters of a signature algorithm found in a CMS.

use der::asn1::ObjectIdentifier;
use der::{Decode, Sequence};
use x509_cert::spki::AlgorithmIdentifierOwned;

use super::verify::Scheme;
use crate::algorithm::{ID_MGF1, ID_RSASSA_PSS};
use crate::cades::AlgorithmIdentifier;
use crate::certificate::RSA_ENCRYPTION;
use crate::{DigestAlgorithm, SignatureAlgorithm};

const ID_SHA1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.14.3.2.26");
/// `trailerFieldBC`, the only one RFC 8017 defines.
const TRAILER_FIELD: u32 = 1;
const DEFAULT_SALT_LENGTH: u32 = 20;

/// `RSASSA-PSS-params` (RFC 4055) with its defaults left out, which are those of SHA-1.
#[derive(Sequence)]
struct PssParams {
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT", optional = "true")]
    hash: Option<AlgorithmIdentifierOwned>,
    #[asn1(context_specific = "1", tag_mode = "EXPLICIT", optional = "true")]
    mask_gen: Option<AlgorithmIdentifierOwned>,
    #[asn1(context_specific = "2", tag_mode = "EXPLICIT", optional = "true")]
    salt_length: Option<u32>,
    #[asn1(context_specific = "3", tag_mode = "EXPLICIT", optional = "true")]
    trailer_field: Option<u32>,
}

/// The scheme of `signature`, or the identifier of what rades does not compute. `digest` is the
/// signer's digest algorithm, which a bare `rsaEncryption` hashes with.
pub(crate) fn signature_scheme(
    signature: &AlgorithmIdentifier,
    digest: &AlgorithmIdentifier,
) -> Result<Scheme, ObjectIdentifier> {
    let oid = signature.oid();
    if oid == RSA_ENCRYPTION {
        return digest_algorithm(digest.oid()).map(Scheme::RsaPkcs1v15);
    }
    if oid == ID_RSASSA_PSS {
        return pss(signature.parameters().unwrap_or_default());
    }
    let names = |algorithm: SignatureAlgorithm| algorithm.identifier().is_ok_and(|i| i.oid == oid);
    DigestAlgorithm::ALL
        .into_iter()
        .find_map(|digest| {
            if names(SignatureAlgorithm::RsaPkcs1v15(digest)) {
                Some(Scheme::RsaPkcs1v15(digest))
            } else if names(SignatureAlgorithm::Ecdsa(digest)) {
                Some(Scheme::Ecdsa(digest))
            } else {
                None
            }
        })
        .ok_or(oid)
}

fn pss(parameters: &[u8]) -> Result<Scheme, ObjectIdentifier> {
    let params = PssParams::from_der(parameters).map_err(|_| ID_RSASSA_PSS)?;
    let hash = params.hash.map_or(ID_SHA1, |hash| hash.oid);
    let mask_hash = match params.mask_gen {
        None => ID_SHA1,
        Some(mask_gen) if mask_gen.oid == ID_MGF1 => mask_gen
            .parameters
            .and_then(|p| p.decode_as::<AlgorithmIdentifierOwned>().ok())
            .map(|hash| hash.oid)
            .ok_or(ID_MGF1)?,
        Some(mask_gen) => return Err(mask_gen.oid),
    };
    let digest = digest_algorithm(hash)?;
    // The `rsa` crate masks with the hash of the message only.
    if mask_hash != hash {
        return Err(mask_hash);
    }
    if params.trailer_field.unwrap_or(TRAILER_FIELD) != TRAILER_FIELD {
        return Err(ID_RSASSA_PSS);
    }
    let salt_len = params.salt_length.unwrap_or(DEFAULT_SALT_LENGTH);
    Ok(Scheme::RsaPss {
        digest,
        salt_len: usize::try_from(salt_len).map_err(|_| ID_RSASSA_PSS)?,
    })
}

fn digest_algorithm(oid: ObjectIdentifier) -> Result<DigestAlgorithm, ObjectIdentifier> {
    DigestAlgorithm::from_oid(oid).ok_or(oid)
}
