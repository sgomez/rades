//! Same-document references and the transforms rades runs, recognized by meaning, not by an `XPath`
//! engine.

use std::borrow::Cow;

use super::tree::{Document, NodeId};
use super::{Canonicalization, DSIG, Method, NodeSet, XmlError};

const BASE64: &str = "http://www.w3.org/2000/09/xmldsig#base64";
const ENVELOPED: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
const XPATH: &str = "http://www.w3.org/TR/1999/REC-xpath-19991116";
const FILTER2: &str = "http://www.w3.org/2002/06/xmldsig-filter2";
const EXC: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Transform {
    Canonicalize(Canonicalization),
    Base64,
    /// `enveloped-signature`: leaves out the `ds:Signature` given.
    Enveloped(NodeId),
    /// Filter 2.0 subtract `/descendant::ds:Signature`, or `XPath`
    /// `not(ancestor-or-self::ds:Signature)`: leaves out every signature.
    OmitSignatures,
    /// Filter 2.0 subtract `/*/ds:Signature`: leaves out the signatures that are children of the
    /// root.
    OmitRootSignatures,
    /// Filter 2.0 subtract `/descendant::*[name()='qname']`: leaves out the elements with that
    /// qualified name.
    OmitNamed(String),
}

/// What flows between transforms.
#[derive(Debug, Clone)]
pub(crate) enum Data<'a> {
    Octets(Vec<u8>),
    Nodes(Cow<'a, Document>, NodeSet),
}

impl Transform {
    /// Reads a `ds:Transform` element.
    pub(crate) fn read(doc: &Document, transform: NodeId) -> Result<Self, XmlError> {
        let element = doc
            .element(transform)
            .ok_or(XmlError::UnknownTransform(String::new()))?;
        let algorithm = element.attribute(None, "Algorithm").unwrap_or_default();
        let unknown = || XmlError::UnknownTransform(algorithm.to_owned());
        if let Some(mut c14n) = Canonicalization::from_uri(algorithm) {
            if c14n.method == Method::Exclusive {
                for list in doc.child_elements(transform, EXC, "InclusiveNamespaces") {
                    let prefixes = doc
                        .element(list)
                        .and_then(|e| e.attribute(None, "PrefixList"))
                        .unwrap_or("");
                    c14n.inclusive_prefixes
                        .extend(prefixes.split_ascii_whitespace().map(str::to_owned));
                }
            }
            return Ok(Self::Canonicalize(c14n));
        }
        match algorithm {
            BASE64 => Ok(Self::Base64),
            ENVELOPED => doc
                .ancestors(transform)
                .find(|&a| doc.is_signature(a))
                .map(Self::Enveloped)
                .ok_or_else(unknown),
            XPATH => {
                let mut paths = doc.child_elements(transform, DSIG, "XPath");
                let (Some(path), None) = (paths.next(), paths.next()) else {
                    return Err(unknown());
                };
                let expression = compact(&doc.text(path));
                let prefix = expression
                    .strip_prefix("not(ancestor-or-self::")
                    .and_then(|r| r.strip_suffix(":Signature)"))
                    .ok_or_else(|| {
                        XmlError::UnknownTransform(format!("{algorithm} {expression}"))
                    })?;
                if doc.namespaces(path).get(prefix).map(String::as_str) == Some(DSIG) {
                    Ok(Self::OmitSignatures)
                } else {
                    Err(XmlError::UnknownTransform(format!(
                        "{algorithm} {expression}"
                    )))
                }
            }
            FILTER2 => {
                if let Some(name) = named_subtraction(doc, transform) {
                    return Ok(Self::OmitNamed(name));
                }
                let mut every = false;
                let mut found = false;
                for path in doc.child_elements(transform, FILTER2, "XPath") {
                    found = true;
                    let e = doc.element(path).expect("an element");
                    let expression = compact(&doc.text(path));
                    let scope = doc.namespaces(path);
                    let signature = |rest: &str| {
                        rest.strip_suffix(":Signature")
                            .is_some_and(|p| scope.get(p).map(String::as_str) == Some(DSIG))
                    };
                    let what = format!("{algorithm} {expression}");
                    if e.attribute(None, "Filter") != Some("subtract") {
                        return Err(XmlError::UnknownTransform(what));
                    }
                    if expression
                        .strip_prefix("/descendant::")
                        .is_some_and(signature)
                    {
                        every = true;
                    } else if !expression.strip_prefix("/*/").is_some_and(signature) {
                        return Err(XmlError::UnknownTransform(what));
                    }
                }
                match (found, every) {
                    (false, _) => Err(unknown()),
                    (true, true) => Ok(Self::OmitSignatures),
                    (true, false) => Ok(Self::OmitRootSignatures),
                }
            }
            _ => Err(unknown()),
        }
    }
}

fn named_subtraction(doc: &Document, transform: NodeId) -> Option<String> {
    let mut paths = doc.child_elements(transform, FILTER2, "XPath");
    let (Some(path), None) = (paths.next(), paths.next()) else {
        return None;
    };
    if doc.element(path)?.attribute(None, "Filter") != Some("subtract") {
        return None;
    }
    let expression = compact(&doc.text(path));
    let quoted = expression
        .strip_prefix("/descendant::*[name()=")?
        .strip_suffix(']')?;
    let name = ['\'', '"']
        .iter()
        .find_map(|&q| quoted.strip_prefix(q)?.strip_suffix(q))?;
    Some(name.to_owned())
}

fn compact(expression: &str) -> String {
    expression
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect()
}

impl Document {
    /// The node set of a same-document URI: `""`, `#id`, `#xpointer(/)` or `#xpointer(id('id'))`.
    pub(crate) fn dereference(&self, uri: &str) -> Result<Data<'_>, XmlError> {
        let (apex, comments) = match uri {
            "" => (Document::document_node(), false),
            "#xpointer(/)" => (Document::document_node(), true),
            _ => match uri
                .strip_prefix("#xpointer(id(")
                .and_then(|r| r.strip_suffix("))"))
            {
                Some(quoted) => {
                    let id = quoted
                        .strip_prefix('\'')
                        .and_then(|q| q.strip_suffix('\''))
                        .or_else(|| quoted.strip_prefix('"').and_then(|q| q.strip_suffix('"')))
                        .ok_or_else(|| XmlError::UnsupportedReference(uri.to_owned()))?;
                    (self.find_id(id)?, true)
                }
                None => match uri.strip_prefix('#') {
                    Some(id) if !id.starts_with("xpointer(") => (self.find_id(id)?, false),
                    _ => return Err(XmlError::UnsupportedReference(uri.to_owned())),
                },
            },
        };
        let set = NodeSet {
            apex,
            excluded: Vec::new(),
            comments,
        };
        Ok(Data::Nodes(Cow::Borrowed(self), set))
    }
}

/// Runs the transforms in order; a node set left at the end goes through C14N 1.0.
pub(crate) fn apply(mut data: Data<'_>, transforms: &[Transform]) -> Result<Vec<u8>, XmlError> {
    for transform in transforms {
        data = match (transform, data) {
            (Transform::Canonicalize(c14n), Data::Nodes(doc, set)) => {
                Data::Octets(doc.canonicalize(&set, c14n))
            }
            (Transform::Base64, Data::Nodes(doc, set)) => {
                Data::Octets(decode_base64(&text_of(&doc, &set))?)
            }
            (Transform::Base64, Data::Octets(bytes)) => {
                Data::Octets(decode_base64(&String::from_utf8_lossy(&bytes))?)
            }
            (t, Data::Octets(bytes)) => {
                let doc = Document::parse(&bytes)?;
                apply_to_nodes(t, Cow::Owned(doc), NodeSet::document())?
            }
            (t, Data::Nodes(doc, set)) => apply_to_nodes(t, doc, set)?,
        };
    }
    Ok(match data {
        Data::Octets(bytes) => bytes,
        Data::Nodes(doc, set) => {
            doc.canonicalize(&set, &Canonicalization::new(Method::Inclusive10, false))
        }
    })
}

fn apply_to_nodes<'a>(
    transform: &Transform,
    doc: Cow<'a, Document>,
    set: NodeSet,
) -> Result<Data<'a>, XmlError> {
    let excluded: Vec<NodeId> = match transform {
        Transform::Canonicalize(c14n) => return Ok(Data::Octets(doc.canonicalize(&set, c14n))),
        Transform::Base64 => unreachable!("handled by the caller"),
        Transform::Enveloped(signature) => {
            if matches!(doc, Cow::Owned(_)) {
                return Err(XmlError::UnknownTransform(format!(
                    "{ENVELOPED} after octets"
                )));
            }
            vec![*signature]
        }
        Transform::OmitSignatures => Document::descendants(&doc, Document::document_node())
            .filter(|&n| doc.is_signature(n))
            .collect(),
        Transform::OmitRootSignatures => doc
            .children(doc.root())
            .iter()
            .copied()
            .filter(|&n| doc.is_signature(n))
            .collect(),
        Transform::OmitNamed(name) => Document::descendants(&doc, Document::document_node())
            .filter(|&n| doc.element(n).is_some_and(|e| e.qname() == *name))
            .collect(),
    };
    Ok(Data::Nodes(doc, set.without(excluded)))
}

fn text_of(doc: &Document, set: &NodeSet) -> String {
    let mut out = String::new();
    let mut stack = vec![set.apex];
    while let Some(id) = stack.pop() {
        if set.excluded.contains(&id) {
            continue;
        }
        if let super::Kind::Text(t) = &doc.node(id).kind {
            out.push_str(t);
        }
        stack.extend(doc.children(id).iter().rev());
    }
    out
}

fn decode_base64(text: &str) -> Result<Vec<u8>, XmlError> {
    let mut out = Vec::new();
    let mut buffer = 0u32;
    let mut bits = 0;
    let mut padding = 0;
    for c in text.bytes().filter(|b| !b.is_ascii_whitespace()) {
        let value = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => {
                padding += 1;
                continue;
            }
            _ => return Err(XmlError::Base64),
        };
        if padding > 0 {
            return Err(XmlError::Base64);
        }
        buffer = (buffer << 6) | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((buffer >> bits) & 0xFF).expect("masked"));
        }
    }
    if padding > 2 || bits >= 6 {
        return Err(XmlError::Base64);
    }
    Ok(out)
}

/// The octets a `ds:Reference` with a same-document URI digests.
pub(crate) fn reference_octets(doc: &Document, reference: NodeId) -> Result<Vec<u8>, XmlError> {
    let uri = doc
        .element(reference)
        .and_then(|e| e.attribute(None, "URI"));
    let uri = uri.ok_or_else(|| XmlError::UnsupportedReference("no URI".into()))?;
    let transforms = doc
        .child_elements(reference, DSIG, "Transforms")
        .flat_map(|t| doc.child_elements(t, DSIG, "Transform").collect::<Vec<_>>())
        .map(|t| Transform::read(doc, t))
        .collect::<Result<Vec<_>, _>>()?;
    apply(doc.dereference(uri)?, &transforms)
}
