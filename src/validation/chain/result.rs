//! The chain that validation reports, and the revocation data that decided it.

use std::sync::Arc;

use crate::{Certificate, Crl};

/// The certificates from that of a signer or a TSA to a trust anchor, both included.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateChain {
    pub(super) certificates: Vec<Arc<Certificate>>,
    /// That used for each certificate.
    pub(super) revocation_data: Vec<Option<Crl>>,
}

/// What told that a certificate was not revoked, or that it was.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RevocationData<'a> {
    /// A CRL of its issuer.
    Crl(&'a Crl),
}

impl CertificateChain {
    /// Each certificate before the one of its issuer, the trust anchor last; it is the only one if
    /// the signer's or the TSA's is itself an anchor.
    pub fn certificates(&self) -> impl ExactSizeIterator<Item = &Certificate> {
        self.certificates.iter().map(AsRef::as_ref)
    }

    /// The revocation data that decided for each of [`certificates`](Self::certificates), in their
    /// order: the latest acceptable one. `None` without any, as for the trust anchor.
    pub fn revocation_data(&self) -> impl ExactSizeIterator<Item = Option<RevocationData<'_>>> {
        let data = self.revocation_data.iter();
        data.map(|crl| crl.as_ref().map(RevocationData::Crl))
    }

    /// Whether there is any for the certificate of the signer or the TSA.
    pub(in crate::validation) fn has_own_revocation_data(&self) -> bool {
        self.revocation_data.first().is_some_and(Option::is_some)
    }
}
