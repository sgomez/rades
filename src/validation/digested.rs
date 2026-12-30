//! Signed octets with their digests, so that many signatures over them hash them once.

use std::cell::OnceCell;

use super::HashFunction;

#[cfg(test)]
thread_local! {
    /// The octets hashed so far by this thread, to test that they are hashed once.
    pub(crate) static HASHED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// The digests this thread has asked for, computed or not, to test that they are not searched.
    pub(crate) static DIGESTS_READ: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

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

    pub(crate) fn octets(&self) -> &'a [u8] {
        self.octets
    }

    pub(crate) fn digest(&self, hash: HashFunction) -> &[u8] {
        #[cfg(test)]
        DIGESTS_READ.set(DIGESTS_READ.get() + 1);
        self.digests[hash as usize].get_or_init(|| {
            #[cfg(test)]
            HASHED.set(HASHED.get() + self.octets.len());
            hash.digest(self.octets)
        })
    }
}
