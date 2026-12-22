//! The time-stamp properties of XAdES 1.3.2 that validation judges.

use super::{DSIG, XADES_132, base64};
use crate::cades::TimeStamps;
use crate::time_stamp::TimeStampToken;
use crate::xml::{self, Canonicalization, NodeId};

/// What a time-stamp property covers.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(in crate::xades) enum Covered {
    SignatureValue,
    /// Every reference but that of the signed properties.
    AllReferences,
    Included(Vec<Include>),
}

/// An `Include` as written.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(in crate::xades) struct Include {
    pub(in crate::xades) uri: String,
    /// Whether it covers what the reference it names yields, as an `IndividualDataObjectsTimeStamp`
    /// has to, rather than the element itself (section 5.2.8.2).
    pub(in crate::xades) is_referenced_data: bool,
}

impl Include {
    fn read(xml: &xml::Document, node: NodeId) -> Self {
        let referenced = xml.attribute(node, "referencedData");
        Self {
            uri: xml.attribute(node, "URI").unwrap_or_default().to_owned(),
            is_referenced_data: matches!(referenced.map(str::trim), Some("true" | "1")),
        }
    }
}

/// A time-stamp property as written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::xades) struct TimeStampProperty {
    pub(in crate::xades) covered: Covered,
    /// The one it names or C14N 1.0; its URI if it is not one of the six.
    pub(in crate::xades) canonicalization: Result<Canonicalization, String>,
    pub(in crate::xades) stamps: TimeStamps,
}

impl TimeStampProperty {
    /// `None` if the property `node` is not one of them.
    pub(super) fn read(xml: &xml::Document, node: NodeId, signed: bool) -> Option<Self> {
        let is = |local| xml.is(node, XADES_132, local);
        let covered = if !signed && is("SignatureTimeStamp") {
            Covered::SignatureValue
        } else if signed && is("AllDataObjectsTimeStamp") {
            Covered::AllReferences
        } else if signed && is("IndividualDataObjectsTimeStamp") {
            let includes = xml.children_named(node, XADES_132, "Include");
            Covered::Included(
                includes
                    .map(|include| Include::read(xml, include))
                    .collect(),
            )
        } else {
            return None;
        };
        let method = xml.child(node, DSIG, "CanonicalizationMethod");
        Some(Self {
            covered,
            canonicalization: method.map_or_else(
                || Ok(Canonicalization::default()),
                |method| xml.canonicalization(method),
            ),
            stamps: stamps(xml, node),
        })
    }
}

/// The tokens in `node`; whatever is not one, a property without any included, is kept apart.
fn stamps(xml: &xml::Document, node: NodeId) -> TimeStamps {
    let mut stamps = TimeStamps::default();
    for child in xml.child_elements(node) {
        if xml.is(child, XADES_132, "EncapsulatedTimeStamp") {
            let der = base64(&xml.text_content(child)).unwrap_or_default();
            match TimeStampToken::read_attribute(&der) {
                Ok(token) => stamps.tokens.push(token),
                Err(_) => stamps.others.push(der),
            }
        } else if xml.is(child, XADES_132, "XMLTimeStamp") {
            stamps.others.push(Vec::new());
        }
    }
    if stamps.tokens.is_empty() && stamps.others.is_empty() {
        stamps.others.push(Vec::new());
    }
    stamps
}
