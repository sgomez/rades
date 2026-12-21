//! Co-signing (O-04): a new last signature over the payload the earlier ones sign.

use super::{Jws, Mechanism, Options, Payload, PendingSignature, Reference, Serialization};
use super::{Signature, rewrite, sig_d};
use crate::{Certificate, DigestAlgorithm, Error, SignatureAlgorithm, SigningTime};

pub(super) const HTTP_HEADERS: &str = "http://uri.etsi.org/19182/HttpHeaders";

impl Jws {
    /// Phase 1 of a B-B co-signature, added last; a compact or flattened JWS becomes general,
    /// every earlier byte kept.
    ///
    /// The co-signature signs with the `b64` of the JWS. An attached payload is the JWS's own and
    /// `content` is empty. A detached one is given again: one document without `sigD`, or one for
    /// each URI of the first signature's `sigD`, whose mechanism and URIs it copies and whose
    /// hashes the documents must match.
    ///
    /// # Errors
    /// - [`Error::MalformedJws`] if the JWS has no signature to join.
    /// - [`Error::DefectiveSignature`] or [`Error::HttpHeadersSigD`] if a signature has a defect
    ///   or an `HttpHeaders` `sigD`.
    /// - [`Error::UnreadableSigD`] if the `sigD` is not one [`Signature::sig_d`] reads.
    /// - [`Error::DetachedContentCount`] if `content` does not give each document, and
    ///   [`Error::SigDHashMismatch`] if one does not match its hash.
    /// - [`Error::UnencodedPayloadMismatch`] if `options` ask for an unencoded payload and the
    ///   JWS's is encoded.
    /// - The errors of [`sign`](super::sign).
    pub fn co_sign(
        &self,
        content: &[&[u8]],
        certificate: &Certificate,
        algorithm: SignatureAlgorithm,
        signing_time: SigningTime,
        options: &Options,
    ) -> Result<PendingSignature, Error> {
        for (index, signature) in self.signatures.iter().enumerate() {
            sound(index, signature)?;
        }
        let first = self.signatures.first().ok_or(Error::MalformedJws {
            reason: "signatures is empty",
        })?;
        let unencoded = !first.b64();
        if options.is_unencoded_payload() && !unencoded {
            return Err(Error::UnencodedPayloadMismatch);
        }
        let sig_d = first
            .get("sigD")
            .map(|_| first.sig_d().ok_or(Error::UnreadableSigD))
            .transpose()?;
        let count = |expected: usize| {
            if content.len() == expected {
                Ok(())
            } else {
                Err(Error::DetachedContentCount {
                    expected,
                    actual: content.len(),
                })
            }
        };
        let references;
        let payload = match (&self.payload, &sig_d) {
            (Some(payload), _) => {
                count(0)?;
                Payload::Attached(payload)
            }
            (None, None) => {
                count(1)?;
                Payload::Detached(content[0])
            }
            (None, Some(sig_d)) => {
                count(sig_d.uris().len())?;
                if sig_d.mechanism() == Mechanism::ObjectIdByUriHash {
                    let digest = match sig_d.hash_method() {
                        Some("S256") => DigestAlgorithm::Sha256,
                        Some("S384") => DigestAlgorithm::Sha384,
                        Some("S512") => DigestAlgorithm::Sha512,
                        _ => return Err(Error::UnreadableSigD),
                    };
                    for (index, (document, hash)) in
                        content.iter().zip(sig_d.hash_values()).enumerate()
                    {
                        if digest.digest(&sig_d::octets(document, unencoded)) != *hash {
                            return Err(Error::SigDHashMismatch { index });
                        }
                    }
                }
                references = sig_d
                    .uris()
                    .iter()
                    .zip(content)
                    .map(|(uri, document)| Reference::new(uri, document))
                    .collect::<Vec<_>>();
                Payload::References {
                    mechanism: sig_d.mechanism(),
                    references: &references,
                }
            }
        };
        let options = options.clone().with_unencoded_payload(unencoded);
        let pending = super::sign(
            payload,
            Serialization::General,
            certificate,
            algorithm,
            signing_time,
            &options,
        )?;
        let jws = rewrite::add_signature(&self.source, self.serialization)?;
        Ok(pending.co_signing(jws))
    }
}

/// Refuses a signature rades does not build on: one with a defect or an `HttpHeaders` `sigD`.
pub(super) fn sound(index: usize, signature: &Signature) -> Result<(), Error> {
    if let Some(defect) = signature.defects().first() {
        return Err(Error::DefectiveSignature {
            signature: index,
            defect: defect.clone(),
        });
    }
    let mechanism = signature.get("sigD").and_then(|sig_d| sig_d.get("mId"));
    if mechanism.and_then(|m| m.as_str()) == Some(HTTP_HEADERS) {
        return Err(Error::HttpHeadersSigD { signature: index });
    }
    Ok(())
}
