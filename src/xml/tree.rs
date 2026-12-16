//! The parsed document: an arena of nodes that keep their byte spans in the original file.

use std::collections::BTreeMap;
use std::ops::Range;

use super::{DSIG, Encoding, XML, XmlError};

/// A node's index in its document.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct NodeId(pub(super) usize);

/// A whole XML file, its bytes kept as read.
#[derive(Debug, Clone)]
pub(crate) struct Document {
    pub(super) bytes: Vec<u8>,
    pub(super) encoding: Encoding,
    pub(super) bom: bool,
    pub(super) nodes: Vec<Node>,
}

#[derive(Debug, Clone)]
pub(crate) struct Node {
    pub(crate) parent: Option<NodeId>,
    pub(crate) children: Vec<NodeId>,
    /// From the first byte of the node to the byte after it.
    pub(crate) span: Range<usize>,
    pub(crate) kind: Kind,
}

#[derive(Debug, Clone)]
pub(crate) enum Kind {
    Document,
    Element(Element),
    /// Character data, CDATA sections included, with references resolved and line ends as LF.
    Text(String),
    Comment(String),
    Pi {
        target: String,
        data: String,
    },
}

#[derive(Debug, Clone)]
pub(crate) struct Element {
    /// `""` when the name has none.
    pub(crate) prefix: String,
    pub(crate) local: String,
    pub(crate) namespace: Option<String>,
    pub(crate) attributes: Vec<Attribute>,
    /// The declarations on this start tag, prefix `""` for the default; uri `""` undeclares it.
    pub(crate) declarations: Vec<(String, String)>,
    pub(crate) start_tag: Range<usize>,
    /// `None` for an empty-element tag.
    pub(crate) end_tag: Option<Range<usize>>,
}

#[derive(Debug, Clone)]
pub(crate) struct Attribute {
    pub(crate) prefix: String,
    pub(crate) local: String,
    pub(crate) namespace: Option<String>,
    /// Normalized as XML 1.0 §3.3.3 does for CDATA.
    pub(crate) value: String,
    pub(crate) span: Range<usize>,
}

impl Element {
    pub(crate) fn qname(&self) -> String {
        qname(&self.prefix, &self.local)
    }

    pub(crate) fn is(&self, namespace: &str, local: &str) -> bool {
        self.local == local && self.namespace.as_deref() == Some(namespace)
    }

    /// The value of the attribute with this namespace (`None` for none) and local name.
    pub(crate) fn attribute(&self, namespace: Option<&str>, local: &str) -> Option<&str> {
        self.attributes
            .iter()
            .find(|a| a.local == local && a.namespace.as_deref() == namespace)
            .map(|a| a.value.as_str())
    }

    /// The identifier values: `Id`, `ID`, `id` without namespace, and `xml:id`.
    pub(crate) fn identifiers(&self) -> impl Iterator<Item = &str> {
        self.attributes
            .iter()
            .filter(|a| match a.namespace.as_deref() {
                None => matches!(a.local.as_str(), "Id" | "ID" | "id"),
                Some(ns) => ns == XML && a.local == "id",
            })
            .map(|a| a.value.as_str())
    }
}

impl Attribute {
    pub(crate) fn qname(&self) -> String {
        qname(&self.prefix, &self.local)
    }
}

fn qname(prefix: &str, local: &str) -> String {
    if prefix.is_empty() {
        local.to_owned()
    } else {
        format!("{prefix}:{local}")
    }
}

impl Document {
    pub(crate) fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub(crate) fn encoding(&self) -> &Encoding {
        &self.encoding
    }

    /// The document node, parent of the root element.
    pub(crate) fn document_node() -> NodeId {
        NodeId(0)
    }

    /// The document element.
    pub(crate) fn root(&self) -> NodeId {
        self.nodes[0]
            .children
            .iter()
            .copied()
            .find(|&c| self.element(c).is_some())
            .expect("a parsed document has a root element")
    }

    pub(crate) fn node(&self, id: NodeId) -> &Node {
        &self.nodes[id.0]
    }

    pub(crate) fn element(&self, id: NodeId) -> Option<&Element> {
        match &self.nodes[id.0].kind {
            Kind::Element(e) => Some(e),
            _ => None,
        }
    }

    pub(crate) fn parent(&self, id: NodeId) -> Option<NodeId> {
        self.nodes[id.0].parent
    }

    pub(crate) fn children(&self, id: NodeId) -> &[NodeId] {
        &self.nodes[id.0].children
    }

    /// The child elements with this namespace and local name.
    pub(crate) fn child_elements<'a>(
        &'a self,
        id: NodeId,
        namespace: &'a str,
        local: &'a str,
    ) -> impl Iterator<Item = NodeId> + 'a {
        self.children(id)
            .iter()
            .copied()
            .filter(move |&c| self.element(c).is_some_and(|e| e.is(namespace, local)))
    }

    pub(crate) fn is(&self, id: NodeId, namespace: &str, local: &str) -> bool {
        self.element(id).is_some_and(|e| e.is(namespace, local))
    }

    pub(crate) fn is_signature(&self, id: NodeId) -> bool {
        self.is(id, DSIG, "Signature")
    }

    /// The node and its descendants, in document order.
    pub(crate) fn descendants(&self, id: NodeId) -> impl Iterator<Item = NodeId> + '_ {
        let mut stack = vec![id];
        std::iter::from_fn(move || {
            let next = stack.pop()?;
            stack.extend(self.children(next).iter().rev());
            Some(next)
        })
    }

    pub(crate) fn ancestors(&self, id: NodeId) -> impl Iterator<Item = NodeId> + '_ {
        std::iter::successors(self.parent(id), |&p| self.parent(p))
    }

    /// The text of every descendant text node, in document order.
    pub(crate) fn text(&self, id: NodeId) -> String {
        self.descendants(id)
            .filter_map(|n| match &self.nodes[n.0].kind {
                Kind::Text(t) => Some(t.as_str()),
                _ => None,
            })
            .collect()
    }

    /// Namespaces in scope on an element, by prefix (`""` for the default), `xml` left out.
    pub(crate) fn namespaces(&self, id: NodeId) -> BTreeMap<String, String> {
        let mut scope = BTreeMap::new();
        let chain: Vec<NodeId> = std::iter::once(id).chain(self.ancestors(id)).collect();
        for &e in chain.iter().rev() {
            if let Some(el) = self.element(e) {
                for (prefix, uri) in &el.declarations {
                    if uri.is_empty() {
                        scope.remove(prefix);
                    } else if prefix != "xml" {
                        scope.insert(prefix.clone(), uri.clone());
                    }
                }
            }
        }
        scope
    }

    /// The only element with this identifier value.
    pub(crate) fn find_id(&self, value: &str) -> Result<NodeId, XmlError> {
        let mut found = None;
        for (i, node) in self.nodes.iter().enumerate() {
            if let Kind::Element(e) = &node.kind {
                if e.identifiers().any(|v| v == value) && found.replace(NodeId(i)).is_some() {
                    return Err(XmlError::RepeatedId(value.to_owned()));
                }
            }
        }
        found.ok_or_else(|| XmlError::MissingId(value.to_owned()))
    }

    /// The characters of a node exactly as in the file.
    pub(crate) fn source_text(&self, id: NodeId) -> String {
        self.encoding.decode(self.source(id))
    }

    /// The bytes of a node exactly as in the file.
    pub(crate) fn source(&self, id: NodeId) -> &[u8] {
        &self.bytes[self.nodes[id.0].span.clone()]
    }
}
