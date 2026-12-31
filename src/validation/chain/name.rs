//! Distinguished names compared as RFC 5280, section 7.1, says.
//!
//! The string preparation is that of RFC 4518 without its NFKC step, for which there is no crate
//! here: a composed letter and its decomposed form do not match.

use der::Encode;
use der::asn1::ObjectIdentifier;
use x509_cert::name::{Name, RelativeDistinguishedName};

use crate::certificate::directory_text;

/// Equal for two names that match, whatever their string types, case and spacing.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct NameKey(Vec<Vec<(ObjectIdentifier, Value)>>);

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum Value {
    Text(String),
    /// The DER of what is not text.
    Other(Vec<u8>),
}

impl NameKey {
    pub(super) fn of(name: &Name) -> Self {
        Self::of_rdns(name.iter_rdn())
    }

    pub(super) fn of_rdns<'a>(rdns: impl Iterator<Item = &'a RelativeDistinguishedName>) -> Self {
        let rdns = rdns.map(|rdn| {
            let attributes = rdn.iter().map(|attribute| {
                let value = match directory_text(&attribute.value) {
                    Some(text) => Value::Text(prepare(&text)),
                    None => Value::Other(attribute.value.to_der().unwrap_or_default()),
                };
                (attribute.oid, value)
            });
            let mut attributes: Vec<_> = attributes.collect();
            // An RDN is a set, whose order in DER depends on the string types.
            attributes.sort();
            attributes
        });
        Self(rdns.collect())
    }

    /// Whether it is `subtree` or a name below it.
    pub(super) fn is_within(&self, subtree: &Self) -> bool {
        self.0.starts_with(&subtree.0)
    }
}

/// `text` without what RFC 4518 ignores, in one case and with single spaces only between words.
fn prepare(text: &str) -> String {
    let folded: String = text
        .chars()
        .filter(|c| c.is_whitespace() || !is_ignored(*c))
        .flat_map(char::to_uppercase)
        .flat_map(char::to_lowercase)
        .collect();
    folded.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Whether RFC 4518, section 2.2, maps `c` to nothing.
fn is_ignored(c: char) -> bool {
    c.is_control()
        || matches!(c,
            '\u{ad}' | '\u{34f}' | '\u{6dd}' | '\u{70f}' | '\u{1806}' | '\u{180b}'..='\u{180e}'
            | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2063}'
            | '\u{206a}'..='\u{206f}' | '\u{fe00}'..='\u{fe0f}' | '\u{feff}'
            | '\u{fff9}'..='\u{fffc}' | '\u{1d173}'..='\u{1d17a}' | '\u{e0001}'
            | '\u{e0020}'..='\u{e007f}')
}
