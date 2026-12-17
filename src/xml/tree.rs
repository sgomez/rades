//! The parsed document: an arena of nodes that keep their spans in the decoded text.
#![expect(
    dead_code,
    reason = "the canonicalizations and insertion read the rest of the tree"
)]

use std::collections::{BTreeMap, HashMap};
use std::ops::Range;

use super::declaration;
use super::encoding::{Encoding, Start};
use super::reader::Reader;
use super::{MAX_SIZE, XmlError};

/// A node's index in its document.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct NodeId(pub(super) usize);

/// A whole XML file: its bytes as read, and their characters.
#[derive(Debug, Clone)]
pub(crate) struct Document {
    pub(super) bytes: Vec<u8>,
    pub(super) encoding: Encoding,
    /// Bytes of the byte order mark.
    pub(super) mark: usize,
    pub(super) text: String,
    pub(super) nodes: Vec<Node>,
}

#[derive(Debug, Clone)]
pub(crate) struct Node {
    pub(crate) parent: Option<NodeId>,
    pub(crate) children: Vec<NodeId>,
    /// From the first character of the node to the one after it, in the decoded text.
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

    /// The value of the attribute with this namespace (`None` for none) and local name.
    pub(crate) fn attribute(&self, namespace: Option<&str>, local: &str) -> Option<&str> {
        self.attributes
            .iter()
            .find(|a| a.local == local && a.namespace.as_deref() == namespace)
            .map(|a| a.value.as_str())
    }

    /// The values of the attributes whose local name is `id`, in any case or namespace.
    pub(crate) fn identifiers(&self) -> impl Iterator<Item = &str> {
        self.attributes
            .iter()
            .filter(|a| a.local.eq_ignore_ascii_case("id"))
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
    /// The document node, parent of the root element.
    pub(crate) const NODE: NodeId = NodeId(0);

    /// The document element.
    pub(crate) fn root(&self) -> NodeId {
        self.children(Self::NODE)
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

    pub(crate) fn ancestors(&self, id: NodeId) -> impl Iterator<Item = NodeId> + '_ {
        std::iter::successors(self.parent(id), |&p| self.parent(p))
    }

    /// Namespaces in scope on an element, by prefix (`""` for the default), `xml` left out.
    pub(crate) fn namespaces(&self, id: NodeId) -> BTreeMap<String, String> {
        let mut scope = BTreeMap::new();
        let chain: Vec<NodeId> = std::iter::once(id).chain(self.ancestors(id)).collect();
        for element in chain.iter().rev().filter_map(|&e| self.element(e)) {
            for (prefix, uri) in &element.declarations {
                if uri.is_empty() {
                    scope.remove(prefix);
                } else if prefix != "xml" {
                    scope.insert(prefix.clone(), uri.clone());
                }
            }
        }
        scope
    }

    /// The first element with `value` as an identifier.
    pub(crate) fn element_by_id(&self, value: &str) -> Option<NodeId> {
        (0..self.nodes.len()).map(NodeId).find(|&n| {
            self.element(n)
                .is_some_and(|e| e.identifiers().any(|v| v == value))
        })
    }

    /// The first child element of `parent` with this namespace and local name.
    pub(crate) fn child_element(
        &self,
        parent: NodeId,
        namespace: &str,
        local: &str,
    ) -> Option<NodeId> {
        self.children(parent).iter().copied().find(|&c| {
            self.element(c)
                .is_some_and(|e| e.local == local && e.namespace.as_deref() == Some(namespace))
        })
    }

    /// Reads a whole file, refusing what two conforming readers could see differently.
    pub(crate) fn parse(bytes: &[u8]) -> Result<Self, XmlError> {
        if bytes.len() > MAX_SIZE {
            return Err(XmlError::Limit("file size"));
        }
        let start = Start::sniff(bytes)?;
        let mark = start.mark_len();
        let (encoding, text, declaration) = if start == Start::Bytes || start == Start::Utf8Mark {
            // The declaration is ASCII, which every encoding left reads alike.
            let head = &bytes[mark..];
            let head = &head[..head
                .iter()
                .position(|&b| b == b'>')
                .map_or(head.len(), |p| p + 1)];
            let head: String = head.iter().map(|&b| char::from(b)).collect();
            let declaration = relocate(declaration::read(&head), Encoding::Latin1, &head, mark)?;
            let encoding = start.encoding(declaration.encoding.as_deref())?;
            (encoding, encoding.decode(bytes, mark)?, declaration)
        } else {
            let encoding = start.encoding(None)?;
            let text = encoding.decode(bytes, mark)?;
            let declaration = relocate(declaration::read(&text), encoding, &text, mark)?;
            start.encoding(declaration.encoding.as_deref())?;
            (encoding, text, declaration)
        };
        let nodes = relocate(
            Reader::new(&text, declaration.end).run(),
            encoding,
            &text,
            mark,
        )?;
        Ok(Self {
            bytes: bytes.to_vec(),
            encoding,
            mark,
            text,
            nodes,
        })
    }

    /// The identifier values that more than one element has, in the order they first appear.
    pub(crate) fn repeated_ids(&self) -> Vec<&str> {
        let mut counts: Vec<(&str, usize)> = Vec::new();
        let mut index: HashMap<&str, usize> = HashMap::new();
        for node in &self.nodes {
            let Kind::Element(element) = &node.kind else {
                continue;
            };
            let mut values: Vec<&str> = element.identifiers().collect();
            values.sort_unstable();
            values.dedup();
            for value in values {
                let at = *index.entry(value).or_insert_with(|| {
                    counts.push((value, 0));
                    counts.len() - 1
                });
                counts[at].1 += 1;
            }
        }
        counts
            .into_iter()
            .filter(|&(_, count)| count > 1)
            .map(|(value, _)| value)
            .collect()
    }
}

/// Turns the offset of an error in `text` into one in the file.
fn relocate<T>(
    result: Result<T, XmlError>,
    encoding: Encoding,
    text: &str,
    mark: usize,
) -> Result<T, XmlError> {
    result.map_err(|error| match error {
        XmlError::Malformed { offset, reason } => XmlError::Malformed {
            offset: encoding.offset(&text[..offset], mark),
            reason,
        },
        XmlError::Doctype { offset } => XmlError::Doctype {
            offset: encoding.offset(&text[..offset], mark),
        },
        other => other,
    })
}
