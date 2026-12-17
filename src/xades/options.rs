//! What the caller chooses beyond the certificate, the algorithm and the signing time.

use super::Canonicalization;
use crate::{Error, ExplicitPolicy, xml};

/// `XAdES` options; none of them writes a property EN 319 132-1 forbids at baseline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    signature_canonicalization: Canonicalization,
    signature_policy: Option<ExplicitPolicy>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            signature_canonicalization: Canonicalization::Exclusive,
            signature_policy: None,
        }
    }
}

impl Options {
    /// Canonicalization of what rades writes, `ds:SignedInfo` and `xades:SignedProperties`:
    /// one of the three without comments, exclusive by default.
    #[must_use]
    pub fn signature_canonicalization(mut self, canonicalization: Canonicalization) -> Self {
        self.signature_canonicalization = canonicalization;
        self
    }

    /// Signs under an explicit signature policy; the implied one cannot be chosen.
    ///
    /// SHA-1 is accepted as the hash of the policy document, which only identifies it.
    #[must_use]
    pub fn signature_policy(mut self, policy: ExplicitPolicy) -> Self {
        self.signature_policy = Some(policy);
        self
    }

    /// The `SignaturePolicyIdentifier` property, empty without a policy.
    pub(super) fn policy_property(&self) -> Result<String, Error> {
        self.signature_policy
            .as_ref()
            .map_or_else(|| Ok(String::new()), super::policy::property)
    }

    /// The canonicalization of what rades writes; the ones with comments are never created.
    pub(super) fn written_canonicalization(&self) -> Result<xml::Canonicalization, Error> {
        let method = match self.signature_canonicalization {
            Canonicalization::Inclusive10 => xml::Method::Inclusive10,
            Canonicalization::Inclusive11 => xml::Method::Inclusive11,
            Canonicalization::Exclusive => xml::Method::Exclusive,
            _ => return Err(Error::CanonicalizationWithComments),
        };
        Ok(xml::Canonicalization::new(method, false))
    }
}
