//! The signing certificate, which the material may have when the signature does not carry it.

use std::collections::HashMap;

use super::InputContext;
use crate::Certificate;
use crate::validation::HashFunction;

/// The positions of the certificates of the material by their digest, for each hash function.
pub(super) type Digests = HashMap<HashFunction, HashMap<Vec<u8>, usize>>;

impl<'a> InputContext<'a> {
    /// The signing certificate of a signature whose signed reference has the digest `reference`:
    /// `carried`, the one the signature identifies, unless it is not the one referenced and the
    /// material has that one.
    pub(crate) fn signing_certificate<'c>(
        &self,
        carried: Option<&'c Certificate>,
        reference: Option<(HashFunction, &[u8])>,
    ) -> Option<&'c Certificate>
    where
        'a: 'c,
    {
        let Some((hash, digest)) = reference else {
            return carried;
        };
        if carried.is_some_and(|certificate| hash.digest(certificate.der()) == digest) {
            return carried;
        }
        let Some(material) = self.context.material else {
            return carried;
        };
        let certificates = material.certificates();
        let mut digests = self.chains.digests.borrow_mut();
        let digests = digests.entry(hash).or_insert_with(|| {
            let digest = |(position, c): (_, &Certificate)| (hash.digest(c.der()), position);
            certificates.iter().enumerate().map(digest).collect()
        });
        let found = digests.get(digest).map(|&position| &certificates[position]);
        found.or(carried)
    }
}
