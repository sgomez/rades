//! Signatures already in a document: finding them, where their unsigned properties go, and whether
//! a change would break one.

use super::XadesError;
use super::write::{XADES, declaration};
use crate::Error;
use crate::xml::{DSIG, Data, Document, NodeId, Position, Transform};

/// The `ds:Signature` with this `Id`.
pub(super) fn signature(doc: &Document, id: &str) -> Result<NodeId, Error> {
    let node = doc
        .find_id(id)
        .map_err(|_| XadesError::SignatureNotFound(id.to_owned()))?;
    if doc.is_signature(node) {
        Ok(node)
    } else {
        Err(XadesError::SignatureNotFound(id.to_owned()).into())
    }
}

fn qualifying_properties(doc: &Document, signature: NodeId) -> Option<NodeId> {
    doc.child_elements(signature, DSIG, "Object")
        .find_map(|o| doc.child_elements(o, XADES, "QualifyingProperties").next())
}

fn opened(doc: &Document, element: NodeId) -> Result<NodeId, Error> {
    let e = doc.element(element).expect("an element");
    if e.end_tag.is_none() {
        return Err(XadesError::EmptyElement(e.qname()).into());
    }
    Ok(element)
}

/// Where an unsigned signature property of `signature` goes, and the text around it.
pub(super) fn unsigned_place(
    doc: &Document,
    signature: NodeId,
    id: &str,
) -> Result<(Position, String, String), Error> {
    let qp =
        qualifying_properties(doc, signature).ok_or_else(|| XadesError::NotXades(id.to_owned()))?;
    let up = doc.child_elements(qp, XADES, "UnsignedProperties").next();
    let usp = up.and_then(|up| {
        doc.child_elements(up, XADES, "UnsignedSignatureProperties")
            .next()
    });
    let (position, scope, open, close) = match (up, usp) {
        (_, Some(usp)) => (Position::LastChild(opened(doc, usp)?), usp, "", ""),
        (Some(up), None) => (
            Position::FirstChild(opened(doc, up)?),
            up,
            "<xades:UnsignedSignatureProperties{}>",
            "</xades:UnsignedSignatureProperties>",
        ),
        (None, None) => (
            Position::LastChild(opened(doc, qp)?),
            qp,
            "<xades:UnsignedProperties{}><xades:UnsignedSignatureProperties>",
            "</xades:UnsignedSignatureProperties></xades:UnsignedProperties>",
        ),
    };
    let xades = declaration(Some((doc, scope)), "xades", XADES);
    Ok((position, open.replace("{}", &xades), close.to_owned()))
}

/// Fails if inserting into `element` changes what a signature in `doc` covers; `signature` says
/// whether what is inserted is a `ds:Signature`.
pub(super) fn check_insertion(
    doc: &Document,
    element: NodeId,
    signature: bool,
) -> Result<(), Error> {
    let inserted_into: Vec<NodeId> = std::iter::once(element)
        .chain(doc.ancestors(element))
        .collect();
    for existing in doc
        .descendants(Document::document_node())
        .filter(|&n| doc.is_signature(n))
    {
        let name = doc
            .element(existing)
            .and_then(|e| e.attribute(None, "Id"))
            .unwrap_or("without id")
            .to_owned();
        let Some(signed_info) = doc.child_elements(existing, DSIG, "SignedInfo").next() else {
            continue;
        };
        for reference in doc.child_elements(signed_info, DSIG, "Reference") {
            let uri = doc
                .element(reference)
                .and_then(|e| e.attribute(None, "URI"))
                .unwrap_or_default();
            if !(uri.is_empty() || uri.starts_with('#')) {
                continue;
            }
            let Ok(Data::Nodes(_, set)) = doc.dereference(uri) else {
                return Err(XadesError::WouldBreak(name).into());
            };
            if !inserted_into.contains(&set.apex) {
                continue;
            }
            let transforms = doc
                .child_elements(reference, DSIG, "Transforms")
                .flat_map(|t| doc.child_elements(t, DSIG, "Transform").collect::<Vec<_>>())
                .map(|t| Transform::read(doc, t))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| XadesError::WouldBreak(name.clone()))?;
            let excluded = transforms.iter().any(|t| match t {
                Transform::Enveloped(s) => inserted_into.contains(s),
                Transform::OmitSignatures => {
                    signature || inserted_into.iter().any(|&n| doc.is_signature(n))
                }
                Transform::OmitRootSignatures => {
                    (signature && element == doc.root())
                        || inserted_into
                            .iter()
                            .any(|&n| doc.is_signature(n) && doc.parent(n) == Some(doc.root()))
                }
                _ => false,
            });
            if !excluded {
                return Err(XadesError::WouldBreak(name).into());
            }
        }
    }
    Ok(())
}
