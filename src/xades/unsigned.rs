//! Where a new unsigned signature property goes: last in the `UnsignedSignatureProperties` of a
//! signature, which are inserted when missing, as are its `UnsignedProperties`.

use std::fmt::Write as _;

use super::read::{XADES_132, qualifying_properties};
use super::{Document, uri};
use crate::Error;
use crate::xml::{self, DSIG, NodeId, Splice};

/// The place of a new unsigned signature property.
pub(super) struct Place {
    pub(super) splice: Splice,
    /// The start tags of the properties that are missing, and their end tags.
    pub(super) open: String,
    pub(super) close: String,
    /// The declarations the property needs when nothing is missing.
    pub(super) declare: String,
}

impl Place {
    /// The splice with the missing properties around what goes there, in whose scope the
    /// `xades` and `ds` prefixes are bound.
    pub(super) fn wrapped(self, open: &str, close: &str) -> Splice {
        let open = format!("{}{open}", self.open);
        let close = format!("{close}{}", self.close);
        self.splice
            .wrapped(open, close, &[("xades", uri::XADES), ("ds", DSIG)])
    }
}

impl Document {
    /// Where a new unsigned signature property of `signature` goes.
    ///
    /// # Errors
    /// [`Error::NoQualifyingProperties`] if `signature` has no XAdES 1.3.2 `QualifyingProperties`,
    /// and [`Error::EmptyElement`] if the property would go into an empty-element tag.
    pub(super) fn unsigned_signature_property(&self, signature: NodeId) -> Result<Place, Error> {
        let xml = &self.xml;
        let qualifying = qualifying_properties(xml, signature)
            .filter(|&qp| xml.is(qp, XADES_132, "QualifyingProperties"))
            .ok_or(Error::NoQualifyingProperties)?;
        let open =
            |name: &str, parent: NodeId| format!("<xades:{name}{}>", self.declarations(parent));
        let unsigned = xml.child(qualifying, XADES_132, "UnsignedProperties");
        let holder = unsigned.and_then(|u| xml.child(u, XADES_132, "UnsignedSignatureProperties"));
        Ok(match (unsigned, holder) {
            (_, Some(holder)) => Place {
                splice: self.inside(holder, false)?,
                open: String::new(),
                close: String::new(),
                declare: self.declarations(holder),
            },
            (Some(unsigned), None) => Place {
                splice: self.inside(unsigned, true)?,
                open: open("UnsignedSignatureProperties", unsigned),
                close: "</xades:UnsignedSignatureProperties>".to_owned(),
                declare: String::new(),
            },
            (None, None) => Place {
                splice: match xml.child(qualifying, XADES_132, "SignedProperties") {
                    Some(signed) => xml.after(signed),
                    None => self.inside(qualifying, true)?,
                },
                open: format!(
                    "{}<xades:UnsignedSignatureProperties>",
                    open("UnsignedProperties", qualifying)
                ),
                close: "</xades:UnsignedSignatureProperties></xades:UnsignedProperties>".to_owned(),
                declare: String::new(),
            },
        })
    }

    /// Where a child of `element` goes, first or last.
    fn inside(&self, element: NodeId, first: bool) -> Result<Splice, Error> {
        let splice = if first {
            self.xml.first_child_of(element)
        } else {
            self.xml.last_child_of(element)
        };
        splice.ok_or_else(|| Error::EmptyElement {
            element: self
                .xml
                .element(element)
                .map(xml::Element::qname)
                .unwrap_or_default(),
        })
    }

    /// The declarations of the `xades` and `ds` prefixes a child of `parent` needs.
    fn declarations(&self, parent: NodeId) -> String {
        let scope = self.xml.namespaces(parent);
        let mut out = String::new();
        for (prefix, namespace) in [("xades", uri::XADES), ("ds", DSIG)] {
            if scope.get(prefix).map(String::as_str) != Some(namespace) {
                let _ = write!(out, " xmlns:{prefix}=\"{namespace}\"");
            }
        }
        out
    }
}
