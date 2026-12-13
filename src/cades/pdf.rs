//! The CMS of a PDF signature.

use der::asn1::{OctetString, SetOfVec};

use super::rewrite::Rewrite;
use super::{
    Options, PendingSignature, PendingSigner, ValueShape, attribute, optional_attributes, pending,
    signing_certificate_v2,
};
use crate::cms::{ID_CONTENT_TYPE, ID_MESSAGE_DIGEST, ID_SIGNING_CERTIFICATE_V2};
use crate::{Certificate, Error, SignatureAlgorithm, SignatureValue, ecdsa};

/// Phase 1 of the `SignedData` of a PDF signature, whose content is the digest of its byte ranges:
/// without `signing-time` nor `cms-algorithm-protection` (EN 319 142-1, section 6.3). The caller
/// checks the content time stamp.
pub(crate) fn sign_pdf(
    digest: &[u8],
    certificate: &Certificate,
    algorithm: SignatureAlgorithm,
    options: &Options,
) -> Result<PendingSignature, Error> {
    let signed_data = Rewrite::new(None)?;
    let mut attributes = vec![
        attribute(ID_MESSAGE_DIGEST, &OctetString::new(digest)?)?,
        attribute(ID_CONTENT_TYPE, &signed_data.content_type())?,
        attribute(
            ID_SIGNING_CERTIFICATE_V2,
            &signing_certificate_v2(certificate, algorithm.digest_algorithm())?,
        )?,
    ];
    attributes.extend(optional_attributes(options)?);
    let signer = PendingSigner {
        signed_attrs: SetOfVec::try_from(attributes)?,
        countersigned: None,
    };
    pending(
        signed_data,
        vec![signer],
        certificate,
        algorithm,
        &options.certificates,
    )
}

impl PendingSignature {
    /// The longest the encoded signature can be.
    pub(crate) fn max_len(self) -> Result<usize, Error> {
        let value = match self.value_shape {
            ValueShape::Rsa { modulus_len } => vec![0xff; modulus_len],
            ValueShape::Ecdsa { order_len } => ecdsa::longest(order_len)?,
        };
        Ok(self.complete(&[SignatureValue::new(value)])?.len())
    }
}
