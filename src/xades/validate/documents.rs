//! The documents outside the signatures that the consumer gives.

use std::collections::{HashMap, HashSet};

use crate::validation::Context;

/// Those of a [`Context`], by their URIs.
pub(super) struct Documents<'a> {
    context: &'a Context<'a>,
    named: HashMap<&'a str, &'a [u8]>,
}

impl<'a> Documents<'a> {
    pub(super) fn of(context: &'a Context<'a>) -> Self {
        let mut named = HashMap::new();
        for reference in context.references() {
            named.entry(reference.uri()).or_insert(reference.content());
        }
        Self { context, named }
    }

    pub(super) fn context(&self) -> &'a Context<'a> {
        self.context
    }

    /// The document named `uri` or, if the signature names no other (`single`), the detached content.
    pub(super) fn get(&self, uri: Option<&str>, single: bool) -> Option<&'a [u8]> {
        uri.and_then(|uri| self.named.get(uri).copied())
            .or_else(|| self.context.content().filter(|_| single))
    }

    /// The octets of all, one with several names counted once: a container may name it at will.
    pub(super) fn size(&self) -> usize {
        let given = self.named.values().copied().chain(self.context.content());
        let distinct: HashSet<_> = given
            .map(|octets| (octets.as_ptr(), octets.len()))
            .collect();
        distinct
            .iter()
            .fold(0, |size: usize, (_, len)| size.saturating_add(*len))
    }
}
