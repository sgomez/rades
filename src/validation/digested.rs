//! Signed octets with their digests, so that many signatures over them hash them once.

use std::cell::OnceCell;

use super::HashFunction;

/// Some octets and the digests computed of them, each on its first use.
pub(crate) struct Digested<'a> {
    octets: &'a [u8],
    digests: [OnceCell<Vec<u8>>; HashFunction::ALL.len()],
}

impl<'a> Digested<'a> {
    pub(crate) fn new(octets: &'a [u8]) -> Self {
        Self {
            octets,
            digests: Default::default(),
        }
    }

    pub(super) fn octets(&self) -> &'a [u8] {
        self.octets
    }

    pub(crate) fn digest(&self, hash: HashFunction) -> &[u8] {
        self.digests[hash as usize].get_or_init(|| hash.digest(self.octets))
    }
}
