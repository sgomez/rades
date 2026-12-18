//! AdES signature formats from the ETSI standards, with the signing key kept outside the crate.

mod algorithm;
pub mod asic;
mod ber;
pub mod cades;
mod certificate;
mod cms;
mod commitment;
mod ecdsa;
mod error;
pub mod pades;
mod pdf;
pub mod pkcs1;
mod signature_policy;
mod signer_attributes;
mod signing;
pub mod time_stamp;
pub mod xades;
mod xml;
mod zip;

/// Throwaway hooks of the ASiC trial, never merged.
#[doc(hidden)]
pub mod trial {
    /// Each entry's name and local bytes (header, data, descriptor), in central order.
    ///
    /// # Errors
    /// Those of the private ZIP reader.
    pub fn zip_locals(bytes: &[u8]) -> Result<Vec<(String, Vec<u8>)>, crate::asic::ZipError> {
        Ok(crate::zip::read(bytes)?
            .into_iter()
            .map(|e| (e.name, e.raw.map(|r| r.local).unwrap_or_default()))
            .collect())
    }
}

pub use der::asn1::ObjectIdentifier;
pub use rand_core;

pub use algorithm::{DigestAlgorithm, SignatureAlgorithm};
pub use certificate::Certificate;
pub use commitment::{
    CommitmentQualifier, CommitmentType, CommitmentTypeIndication, OtherCommitmentType,
};
pub use error::Error;
pub use signature_policy::{
    DisplayText, DocSpecification, ExplicitPolicy, NoticeReference, PolicyDocument,
    PolicyHashAlgorithm, PolicyIdentifier, PolicyQualifier, SignaturePolicy, SignaturePolicyStore,
    UserNotice,
};
pub use signer_attributes::{SignerAttributesV2, SignerLocation};
pub use signing::{DataToSign, SignatureValue, SigningTime};
