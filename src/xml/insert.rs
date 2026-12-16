//! Inserts text into the original bytes; nothing else changes but `<e/>` becoming `<e></e>`.

use super::XmlError;
use super::tree::{Document, Kind, NodeId};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Position {
    FirstChild(NodeId),
    LastChild(NodeId),
    Before(NodeId),
    After(NodeId),
}

struct Expansion {
    id: NodeId,
    first: Vec<u8>,
    last: Vec<u8>,
}

impl Document {
    /// The file with each text inserted, in the document's encoding; texts at one offset keep
    /// their order.
    pub(crate) fn insert(&self, edits: &[(Position, &str)]) -> Result<Vec<u8>, XmlError> {
        // (start, end, replacement): the bytes in start..end are replaced.
        let mut splices: Vec<(usize, usize, Vec<u8>)> = Vec::new();
        let mut expansions: Vec<Expansion> = Vec::new();
        for &(position, text) in edits {
            let bytes = self.encoding.encode(text);
            let (Position::FirstChild(id)
            | Position::LastChild(id)
            | Position::Before(id)
            | Position::After(id)) = position;
            if id == Document::document_node() {
                return Err(XmlError::Position("the document node"));
            }
            let node = self.node(id);
            let offset = match position {
                Position::Before(_) => node.span.start,
                Position::After(_) => node.span.end,
                Position::FirstChild(_) | Position::LastChild(_) => {
                    let Kind::Element(e) = &node.kind else {
                        return Err(XmlError::Position(
                            "children of a node that is not an element",
                        ));
                    };
                    let first = matches!(position, Position::FirstChild(_));
                    match &e.end_tag {
                        Some(_) if first => e.start_tag.end,
                        Some(end) => end.start,
                        None => {
                            if !expansions.iter().any(|x| x.id == id) {
                                expansions.push(Expansion {
                                    id,
                                    first: Vec::new(),
                                    last: Vec::new(),
                                });
                            }
                            let x = expansions.iter_mut().find(|x| x.id == id).expect("pushed");
                            if first { &mut x.first } else { &mut x.last }
                                .extend_from_slice(&bytes);
                            continue;
                        }
                    }
                }
            };
            splices.push((offset, offset, bytes));
        }
        for x in expansions {
            let e = self.element(x.id).expect("only elements expand");
            let mut bytes = b">".to_vec();
            bytes.extend(x.first);
            bytes.extend(x.last);
            bytes.extend(self.encoding.encode(&format!("</{}>", e.qname())));
            splices.push((e.start_tag.end - 2, e.start_tag.end, bytes));
        }
        splices.sort_by_key(|&(start, end, _)| (start, end));
        let mut out =
            Vec::with_capacity(self.bytes.len() + splices.iter().map(|s| s.2.len()).sum::<usize>());
        let mut cursor = 0;
        for (start, end, bytes) in splices {
            out.extend_from_slice(&self.bytes[cursor..start]);
            out.extend_from_slice(&bytes);
            cursor = end;
        }
        out.extend_from_slice(&self.bytes[cursor..]);
        Ok(out)
    }
}
